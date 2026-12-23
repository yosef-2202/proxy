"""Authenticated WebSocket-to-TCP proxy server."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
import os
import socket
import sys
from typing import Any

from aiohttp import WSMsgType, web

CHUNK_SIZE = 32768
HANDSHAKE_TIMEOUT = 15
DNS_TIMEOUT = 10
CONNECT_TIMEOUT = 15
MAX_WS_MSG_SIZE = 4 * 1024 * 1024

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ws_proxy.server")


def is_blocked_ip(ip_str: str) -> bool:
    """Return True if ip_str is invalid or belongs to a non-public IP range."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _is_truthy(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on"}


async def relay_tcp_and_ws(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ws: web.WebSocketResponse,
) -> None:
    """Bidirectionally relay bytes between a TCP stream and a WebSocket with half-close."""
    local_eof = False
    remote_eof = False
    stop_event = asyncio.Event()

    async def tcp_to_ws() -> None:
        nonlocal local_eof
        try:
            while not stop_event.is_set():
                data = await reader.read(CHUNK_SIZE)
                if not data:
                    local_eof = True
                    if not ws.closed:
                        await ws.send_json({"eof": True})
                    if remote_eof and not ws.closed:
                        await ws.close()
                    return
                if ws.closed:
                    return
                await ws.send_bytes(data)
        except (OSError, ConnectionError, asyncio.CancelledError):
            if not ws.closed:
                await ws.close()
            raise
        except Exception:
            if not ws.closed:
                await ws.close()
            raise

    async def ws_to_tcp() -> None:
        nonlocal remote_eof
        try:
            async for msg in ws:
                if msg.type == WSMsgType.BINARY:
                    writer.write(msg.data)
                    await writer.drain()
                elif msg.type == WSMsgType.TEXT:
                    try:
                        payload = json.loads(msg.data)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(payload, dict) and payload.get("eof") is True:
                        remote_eof = True
                        try:
                            if writer.can_write_eof():
                                writer.write_eof()
                                await writer.drain()
                        except (OSError, RuntimeError, ConnectionError):
                            pass
                        if local_eof:
                            if not ws.closed:
                                await ws.close()
                            break
                elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.ERROR):
                    break
        finally:
            stop_event.set()

    task_tcp = asyncio.create_task(tcp_to_ws())
    task_ws = asyncio.create_task(ws_to_tcp())

    try:
        done, pending = await asyncio.wait(
            {task_tcp, task_ws},
            return_when=asyncio.FIRST_COMPLETED,
        )

        # If one side failed or the WebSocket loop ended without both EOFs,
        # tear down the sibling task immediately.
        should_cancel = False
        for task in done:
            if task.cancelled() or task.exception() is not None:
                should_cancel = True
            elif task is task_ws and not (remote_eof and local_eof):
                should_cancel = True

        if should_cancel:
            if not ws.closed:
                await ws.close()
            for task in pending:
                task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
    finally:
        for task in (task_tcp, task_ws):
            if not task.done():
                task.cancel()
        await asyncio.gather(task_tcp, task_ws, return_exceptions=True)
        if not ws.closed:
            await ws.close()
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ConnectionError):
            pass


def _parse_handshake(raw_text: str) -> tuple[str, int]:
    try:
        data: Any = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON handshake") from exc

    if not isinstance(data, dict):
        raise ValueError("Handshake must be a JSON object")

    host = data.get("host")
    port = data.get("port")

    if not isinstance(host, str) or not host.strip():
        raise ValueError("Invalid target host")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("Invalid target port")

    return host.strip(), port


def _check_bearer_token(request: web.Request, expected_token: str) -> bool:
    auth_header = request.headers.get("Authorization", "")
    prefix = "Bearer "
    if not auth_header.startswith(prefix):
        return False
    provided = auth_header[len(prefix) :]
    return hmac.compare_digest(provided, expected_token)


def create_app(token: str, allow_private: bool = False) -> web.Application:
    """Create the aiohttp proxy web application."""
    if not token:
        raise ValueError("PROXY_TOKEN must not be empty")

    app = web.Application()

    async def health_handler(_request: web.Request) -> web.Response:
        return web.Response(text="ok\n", status=200)

    async def ws_handler(request: web.Request) -> web.StreamResponse:
        if not _check_bearer_token(request, token):
            logger.warning("Rejected unauthorized /ws request from %s", request.remote)
            return web.Response(text="Unauthorized\n", status=401)

        ws = web.WebSocketResponse(
            heartbeat=30,
            autoping=True,
            max_msg_size=MAX_WS_MSG_SIZE,
        )
        await ws.prepare(request)

        try:
            msg = await asyncio.wait_for(ws.receive(), timeout=HANDSHAKE_TIMEOUT)
        except asyncio.TimeoutError:
            await ws.send_json({"ok": False, "error": "Handshake timeout"})
            await ws.close()
            return ws

        if msg.type != WSMsgType.TEXT:
            await ws.send_json({"ok": False, "error": "Expected JSON text handshake"})
            await ws.close()
            return ws

        try:
            host, port = _parse_handshake(msg.data)
        except ValueError as exc:
            await ws.send_json({"ok": False, "error": str(exc)})
            await ws.close()
            return ws

        loop = asyncio.get_running_loop()
        try:
            addrinfos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
                timeout=DNS_TIMEOUT,
            )
        except (socket.gaierror, asyncio.TimeoutError, OSError) as exc:
            await ws.send_json({"ok": False, "error": f"DNS resolution failed: {exc}"})
            await ws.close()
            return ws

        if not addrinfos:
            await ws.send_json({"ok": False, "error": "No addresses resolved for target"})
            await ws.close()
            return ws

        resolved_ips: list[str] = []
        seen: set[str] = set()
        for info in addrinfos:
            ip_str = info[4][0]
            if not allow_private and is_blocked_ip(ip_str):
                logger.warning("Blocked private/disallowed target %s (%s)", host, ip_str)
                await ws.send_json({"ok": False, "error": "Target address is not allowed"})
                await ws.close()
                return ws
            if ip_str not in seen:
                seen.add(ip_str)
                resolved_ips.append(ip_str)

        reader: asyncio.StreamReader | None = None
        writer: asyncio.StreamWriter | None = None
        last_error: str = "Connection failed"

        for ip_str in resolved_ips:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip_str, port),
                    timeout=CONNECT_TIMEOUT,
                )
                break
            except (OSError, asyncio.TimeoutError) as exc:
                last_error = str(exc) or type(exc).__name__

        if reader is None or writer is None:
            await ws.send_json({"ok": False, "error": f"Upstream connect failed: {last_error}"})
            await ws.close()
            return ws

        logger.info("Opened tunnel to %s:%d", host, port)
        try:
            await ws.send_json({"ok": True})
            await relay_tcp_and_ws(reader, writer, ws)
        finally:
            logger.info("Closed tunnel to %s:%d", host, port)

        return ws

    app.router.add_get("/", health_handler)
    app.router.add_get("/ws", ws_handler)
    return app


def main() -> None:
    token = os.getenv("PROXY_TOKEN", "").strip()
    if not token:
        print(
            "ERROR: Environment variable PROXY_TOKEN is required and must not be empty.",
            file=sys.stderr,
        )
        sys.exit(1)

    host = os.getenv("HOST", "0.0.0.0")
    port_raw = os.getenv("PORT", "8080")
    try:
        port = int(port_raw)
    except ValueError:
        print(f"ERROR: Invalid PORT value: {port_raw!r}", file=sys.stderr)
        sys.exit(1)

    allow_private = _is_truthy(os.getenv("ALLOW_PRIVATE_TARGETS"))
    if allow_private:
        logger.warning("ALLOW_PRIVATE_TARGETS is enabled; private/loopback targets are permitted.")

    app = create_app(token=token, allow_private=allow_private)
    logger.info("Starting WebSocket proxy server on %s:%d", host, port)
    web.run_app(app, host=host, port=port, print=None)


if __name__ == "__main__":
    main()
