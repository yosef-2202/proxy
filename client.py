"""Local SOCKS5 + HTTP/HTTPS proxy client forwarding over WebSocket."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import socket
import struct
import sys
from urllib.parse import urlsplit, urlunsplit

import aiohttp
from aiohttp import WSMsgType

CHUNK_SIZE = 32768
MAX_HEADER_SIZE = 65536
HANDSHAKE_TIMEOUT = 20
MAX_WS_MSG_SIZE = 4 * 1024 * 1024

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ws_proxy.client")


def normalize_server_url(raw_url: str) -> str:
    """Convert http/https URLs to ws/wss and ensure a WebSocket endpoint path."""
    url = raw_url.strip()
    if not url:
        raise ValueError("Server URL must not be empty")

    if "://" not in url:
        url = f"wss://{url}"

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme == "http":
        scheme = "ws"
    elif scheme == "https":
        scheme = "wss"
    elif scheme not in {"ws", "wss"}:
        raise ValueError(f"Unsupported server URL scheme: {parts.scheme!r}")

    path = parts.path
    if not path or path == "/":
        path = "/ws"

    return urlunsplit((scheme, parts.netloc, path, parts.query, ""))


async def relay_tcp_and_ws(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ws: aiohttp.ClientWebSocketResponse,
) -> None:
    """Bidirectionally relay bytes between a local TCP stream and a WebSocket with half-close."""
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


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    """Parse host:port or [ipv6]:port authority strings."""
    authority = authority.strip()
    if not authority:
        raise ValueError("Empty target host")

    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            raise ValueError("Invalid IPv6 host syntax")
        host = authority[1:end]
        rest = authority[end + 1 :]
        if not rest:
            return host, default_port
        if not rest.startswith(":"):
            raise ValueError("Invalid IPv6 port syntax")
        port = int(rest[1:])
    elif ":" in authority:
        host, port_str = authority.rsplit(":", 1)
        port = int(port_str)
    else:
        host = authority
        port = default_port

    if not host or not (1 <= port <= 65535):
        raise ValueError("Invalid target host or port")
    return host, port


async def _send_http_error(writer: asyncio.StreamWriter, status: str) -> None:
    resp = (
        f"HTTP/1.1 {status}\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(resp)
    await writer.drain()


class LocalProxyServer:
    """Local TCP listener supporting both SOCKS5 and HTTP/HTTPS proxying."""

    def __init__(
        self,
        listen_host: str,
        listen_port: int,
        server_url: str,
        token: str,
    ) -> None:
        if not token:
            raise ValueError("PROXY_TOKEN must not be empty")
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.server_url = normalize_server_url(server_url)
        self.token = token
        self._session: aiohttp.ClientSession | None = None
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    @property
    def port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self.listen_port

    async def start(self) -> None:
        # trust_env=False prevents self-looping when Windows system proxy points to this port.
        self._session = aiohttp.ClientSession(trust_env=False)
        self._server = await asyncio.start_server(
            self._spawn_client,
            host=self.listen_host,
            port=self.listen_port,
        )
        logger.info(
            "Local proxy listening on %s:%d -> %s",
            self.listen_host,
            self.port,
            self.server_url,
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

        if self._tasks:
            tasks = list(self._tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._tasks.clear()

        if self._session is not None:
            await self._session.close()
            self._session = None

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    def _spawn_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _open_tunnel(self, host: str, port: int) -> aiohttp.ClientWebSocketResponse:
        if self._session is None:
            raise RuntimeError("Client session is not started")

        ws = await asyncio.wait_for(
            self._session.ws_connect(
                self.server_url,
                headers={"Authorization": f"Bearer {self.token}"},
                heartbeat=30,
                autoping=True,
                max_msg_size=MAX_WS_MSG_SIZE,
            ),
            timeout=HANDSHAKE_TIMEOUT,
        )
        try:
            await ws.send_json({"host": host, "port": port})
            msg = await asyncio.wait_for(ws.receive(), timeout=HANDSHAKE_TIMEOUT)
            if msg.type != WSMsgType.TEXT:
                raise RuntimeError("Invalid handshake response from server")
            payload = json.loads(msg.data)
            if not isinstance(payload, dict) or not payload.get("ok"):
                err = payload.get("error", "Tunnel rejected") if isinstance(payload, dict) else "Tunnel rejected"
                raise RuntimeError(str(err))
            return ws
        except Exception:
            if not ws.closed:
                await ws.close()
            raise

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            first = await asyncio.wait_for(reader.readexactly(1), timeout=30)
            if first == b"\x05":
                await self._handle_socks5(reader, writer)
            else:
                await self._handle_http(first, reader, writer)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError):
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                pass
        except asyncio.CancelledError:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                pass
            raise
        except Exception as exc:
            logger.debug("Client connection error: %s", exc)
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                pass

    async def _handle_socks5(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        nmethods = (await reader.readexactly(1))[0]
        await reader.readexactly(nmethods)
        # Reply: SOCKS5, no authentication required (loopback listener).
        writer.write(b"\x05\x00")
        await writer.drain()

        ver, cmd, _rsv, atyp = await reader.readexactly(4)
        if ver != 0x05:
            writer.close()
            await writer.wait_closed()
            return
        if cmd != 0x01:
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        if atyp == 0x01:
            raw_addr = await reader.readexactly(4)
            host = socket.inet_ntop(socket.AF_INET, raw_addr)
        elif atyp == 0x03:
            domain_len = (await reader.readexactly(1))[0]
            raw_domain = await reader.readexactly(domain_len)
            host = raw_domain.decode("utf-8")
        elif atyp == 0x04:
            raw_addr = await reader.readexactly(16)
            host = socket.inet_ntop(socket.AF_INET6, raw_addr)
        else:
            writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        port = struct.unpack("!H", await reader.readexactly(2))[0]

        try:
            ws = await self._open_tunnel(host, port)
        except Exception as exc:
            logger.warning("SOCKS5 tunnel failed for %s:%d: %s", host, port, exc)
            writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        await relay_tcp_and_ws(reader, writer, ws)

    async def _handle_http(
        self,
        first_byte: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        buf = bytearray(first_byte)
        while b"\r\n\r\n" not in buf:
            if len(buf) > MAX_HEADER_SIZE:
                await _send_http_error(writer, "431 Request Header Fields Too Large")
                writer.close()
                await writer.wait_closed()
                return
            chunk = await asyncio.wait_for(reader.read(4096), timeout=30)
            if not chunk:
                writer.close()
                await writer.wait_closed()
                return
            buf.extend(chunk)

        sep = buf.index(b"\r\n\r\n")
        header_bytes = bytes(buf[:sep])
        rest = bytes(buf[sep + 4 :])

        lines = header_bytes.decode("latin-1").split("\r\n")
        if not lines or len(lines[0].split(" ")) < 3:
            await _send_http_error(writer, "400 Bad Request")
            writer.close()
            await writer.wait_closed()
            return

        method, target, version = lines[0].split(" ", 2)
        header_lines = lines[1:]

        if method.upper() == "CONNECT":
            try:
                host, port = _parse_host_port(target, 443)
            except ValueError:
                await _send_http_error(writer, "400 Bad Request")
                writer.close()
                await writer.wait_closed()
                return

            try:
                ws = await self._open_tunnel(host, port)
            except Exception as exc:
                logger.warning("CONNECT tunnel failed for %s:%d: %s", host, port, exc)
                await _send_http_error(writer, "502 Bad Gateway")
                writer.close()
                await writer.wait_closed()
                return

            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            if rest:
                await ws.send_bytes(rest)
            await relay_tcp_and_ws(reader, writer, ws)
            return

        # Plain HTTP proxy request
        host_header = ""
        filtered_headers: list[str] = []
        for line in header_lines:
            if ":" not in line:
                continue
            name, _val = line.split(":", 1)
            lower = name.strip().lower()
            if lower in {"proxy-connection", "proxy-authorization", "connection"}:
                continue
            if lower == "host":
                host_header = _val.strip()
            filtered_headers.append(line)

        parsed = urlsplit(target)
        if parsed.scheme and parsed.netloc:
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            rel_path = parsed.path or "/"
            if parsed.query:
                rel_path = f"{rel_path}?{parsed.query}"
        elif host_header:
            try:
                host, port = _parse_host_port(host_header, 80)
            except ValueError:
                await _send_http_error(writer, "400 Bad Request")
                writer.close()
                await writer.wait_closed()
                return
            rel_path = target or "/"
        else:
            await _send_http_error(writer, "400 Bad Request")
            writer.close()
            await writer.wait_closed()
            return

        filtered_headers.append("Connection: close")
        rewritten = (
            f"{method} {rel_path} {version}\r\n"
            + "\r\n".join(filtered_headers)
            + "\r\n\r\n"
        ).encode("latin-1")

        try:
            ws = await self._open_tunnel(host, port)
        except Exception as exc:
            logger.warning("HTTP tunnel failed for %s:%d: %s", host, port, exc)
            await _send_http_error(writer, "502 Bad Gateway")
            writer.close()
            await writer.wait_closed()
            return

        await ws.send_bytes(rewritten + rest)
        await relay_tcp_and_ws(reader, writer, ws)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local SOCKS5 + HTTP/HTTPS proxy client forwarding via WebSocket."
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Local listen address (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=1080,
        help="Local listen port (default: 1080)",
    )
    parser.add_argument(
        "--server",
        default=os.getenv("PROXY_SERVER", ""),
        help="Remote WebSocket proxy URL (e.g. wss://your-app.onrender.com/ws)",
    )
    parser.add_argument(
        "--token",
        default=os.getenv("PROXY_TOKEN", ""),
        help="Bearer token matching server PROXY_TOKEN",
    )
    return parser


def main() -> None:
    args = _build_parser().parse_args()
    if not args.server:
        print("ERROR: --server (or PROXY_SERVER env var) is required.", file=sys.stderr)
        sys.exit(1)
    if not args.token:
        print("ERROR: --token (or PROXY_TOKEN env var) is required.", file=sys.stderr)
        sys.exit(1)

    proxy = LocalProxyServer(
        listen_host=args.host,
        listen_port=args.port,
        server_url=args.server,
        token=args.token,
    )

    async def runner() -> None:
        await proxy.start()
        try:
            await proxy.serve_forever()
        finally:
            await proxy.stop()

    try:
        asyncio.run(runner())
    except KeyboardInterrupt:
        logger.info("Stopped by user.")


if __name__ == "__main__":
    main()
