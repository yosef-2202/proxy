"""Self-contained tests for ws_proxy server and local client."""

from __future__ import annotations

import asyncio
import json
import struct
import unittest

import aiohttp
from aiohttp import web

from client import LocalProxyServer
from server import create_app, is_blocked_ip


async def _start_app_ephemeral(app: web.Application) -> tuple[web.AppRunner, int]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    sockets = site._server.sockets  # type: ignore[union-attr]
    port = int(sockets[0].getsockname()[1])
    return runner, port


async def _read_http_response(reader: asyncio.StreamReader) -> bytes:
    data = await asyncio.wait_for(reader.read(), timeout=10)
    return data


async def _start_dummy_http_server() -> tuple[web.AppRunner, int]:
    app = web.Application()

    async def handle_get(_request: web.Request) -> web.Response:
        return web.json_response({"method": "GET", "path": _request.path_qs})

    async def handle_post(request: web.Request) -> web.Response:
        body = await request.text()
        return web.json_response({"method": "POST", "body": body})

    app.router.add_get("/hello", handle_get)
    app.router.add_post("/echo", handle_post)
    return await _start_app_ephemeral(app)


async def _start_dummy_echo_server() -> tuple[asyncio.AbstractServer, int]:
    """TCP server that reads until client EOF, then replies with 'ECHO:' + payload."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            chunks: list[bytes] = []
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                chunks.append(data)
            writer.write(b"ECHO:" + b"".join(chunks))
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = int(server.sockets[0].getsockname()[1])
    return server, port


class WsProxyTests(unittest.IsolatedAsyncioTestCase):
    def test_is_blocked_ip(self) -> None:
        blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "::1",
            "::ffff:127.0.0.1",
        ]
        allowed = [
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ]
        for ip in blocked:
            with self.subTest(blocked_ip=ip):
                self.assertTrue(is_blocked_ip(ip), f"Expected {ip} to be blocked")
        for ip in allowed:
            with self.subTest(allowed_ip=ip):
                self.assertFalse(is_blocked_ip(ip), f"Expected {ip} to be allowed")

    async def test_health_endpoint(self) -> None:
        runner, port = await _start_app_ephemeral(create_app(token="secret-token"))
        try:
            async with aiohttp.ClientSession(trust_env=False) as session:
                async with session.get(f"http://127.0.0.1:{port}/") as resp:
                    self.assertEqual(resp.status, 200)
                    text = await resp.text()
                    self.assertEqual(text.strip(), "ok")
        finally:
            await runner.cleanup()

    async def test_ws_rejects_missing_or_wrong_auth(self) -> None:
        runner, port = await _start_app_ephemeral(create_app(token="secret-token"))
        url = f"ws://127.0.0.1:{port}/ws"
        try:
            async with aiohttp.ClientSession(trust_env=False) as session:
                # Missing Authorization header
                with self.assertRaises(aiohttp.WSServerHandshakeError) as ctx1:
                    await session.ws_connect(url)
                self.assertEqual(ctx1.exception.status, 401)

                # Wrong token
                with self.assertRaises(aiohttp.WSServerHandshakeError) as ctx2:
                    await session.ws_connect(url, headers={"Authorization": "Bearer wrong"})
                self.assertEqual(ctx2.exception.status, 401)
        finally:
            await runner.cleanup()

    async def test_ws_rejects_private_target_by_default(self) -> None:
        runner, port = await _start_app_ephemeral(create_app(token="secret-token", allow_private=False))
        url = f"ws://127.0.0.1:{port}/ws"
        try:
            async with aiohttp.ClientSession(trust_env=False) as session:
                async with session.ws_connect(
                    url, headers={"Authorization": "Bearer secret-token"}
                ) as ws:
                    await ws.send_json({"host": "127.0.0.1", "port": port})
                    msg = await ws.receive()
                    self.assertEqual(msg.type, aiohttp.WSMsgType.TEXT)
                    payload = json.loads(msg.data)
                    self.assertFalse(payload["ok"])
                    self.assertIn("not allowed", payload["error"].lower())
        finally:
            await runner.cleanup()

    async def test_e2e_plain_http_get_and_post(self) -> None:
        target_runner, target_port = await _start_dummy_http_server()
        proxy_runner, proxy_port = await _start_app_ephemeral(
            create_app(token="secret-token", allow_private=True)
        )
        local_client = LocalProxyServer(
            listen_host="127.0.0.1",
            listen_port=0,
            server_url=f"http://127.0.0.1:{proxy_port}",
            token="secret-token",
        )
        await local_client.start()
        proxy_url = f"http://127.0.0.1:{local_client.port}"
        try:
            async with aiohttp.ClientSession(trust_env=False) as session:
                async with session.get(
                    f"http://127.0.0.1:{target_port}/hello?a=1", proxy=proxy_url
                ) as resp:
                    self.assertEqual(resp.status, 200)
                    data = await resp.json()
                    self.assertEqual(data, {"method": "GET", "path": "/hello?a=1"})

                payload_body = "xin-chao-ws-proxy-" + ("x" * 2048)
                async with session.post(
                    f"http://127.0.0.1:{target_port}/echo",
                    data=payload_body,
                    proxy=proxy_url,
                ) as resp:
                    self.assertEqual(resp.status, 200)
                    data = await resp.json()
                    self.assertEqual(data, {"method": "POST", "body": payload_body})
        finally:
            await local_client.stop()
            await proxy_runner.cleanup()
            await target_runner.cleanup()

    async def test_e2e_http_connect_with_half_close(self) -> None:
        echo_server, echo_port = await _start_dummy_echo_server()
        proxy_runner, proxy_port = await _start_app_ephemeral(
            create_app(token="secret-token", allow_private=True)
        )
        local_client = LocalProxyServer(
            listen_host="127.0.0.1",
            listen_port=0,
            server_url=f"ws://127.0.0.1:{proxy_port}/ws",
            token="secret-token",
        )
        await local_client.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", local_client.port)
            try:
                req = f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
                writer.write(req.encode("ascii"))
                await writer.drain()

                header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
                self.assertIn(b"200 Connection Established", header)

                message = b"half-close-payload-123456"
                writer.write(message)
                await writer.drain()
                writer.write_eof()

                response = await _read_http_response(reader)
                self.assertEqual(response, b"ECHO:" + message)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, ConnectionError):
                    pass
        finally:
            await local_client.stop()
            await proxy_runner.cleanup()
            echo_server.close()
            await echo_server.wait_closed()

    async def test_e2e_socks5_ipv4_and_domain(self) -> None:
        target_runner, target_port = await _start_dummy_http_server()
        proxy_runner, proxy_port = await _start_app_ephemeral(
            create_app(token="secret-token", allow_private=True)
        )
        local_client = LocalProxyServer(
            listen_host="127.0.0.1",
            listen_port=0,
            server_url=f"ws://127.0.0.1:{proxy_port}/ws",
            token="secret-token",
        )
        await local_client.start()

        async def do_socks5_get(atyp: int, host_bytes: bytes, host_header: str) -> bytes:
            reader, writer = await asyncio.open_connection("127.0.0.1", local_client.port)
            try:
                # Greeting: SOCKS5, 1 method (no auth)
                writer.write(b"\x05\x01\x00")
                await writer.drain()
                greeting_reply = await asyncio.wait_for(reader.readexactly(2), timeout=10)
                self.assertEqual(greeting_reply, b"\x05\x00")

                # CONNECT request
                req = b"\x05\x01\x00" + bytes([atyp]) + host_bytes + struct.pack("!H", target_port)
                writer.write(req)
                await writer.drain()

                reply = await asyncio.wait_for(reader.readexactly(10), timeout=10)
                self.assertEqual(reply[:2], b"\x05\x00")

                http_req = (
                    f"GET /hello?atyp={atyp} HTTP/1.1\r\n"
                    f"Host: {host_header}:{target_port}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(http_req)
                await writer.drain()

                return await _read_http_response(reader)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, ConnectionError):
                    pass

        try:
            # ATYP=0x01 (IPv4 127.0.0.1)
            raw_ipv4 = bytes([127, 0, 0, 1])
            resp_v4 = await do_socks5_get(0x01, raw_ipv4, "127.0.0.1")
            self.assertIn(b"200 OK", resp_v4)
            body_v4 = json.loads(resp_v4.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
            self.assertEqual(body_v4, {"method": "GET", "path": "/hello?atyp=1"})

            # ATYP=0x03 (domain "localhost")
            domain = b"localhost"
            resp_dom = await do_socks5_get(0x03, bytes([len(domain)]) + domain, "localhost")
            self.assertIn(b"200 OK", resp_dom)
            body_dom = json.loads(resp_dom.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
            self.assertEqual(body_dom, {"method": "GET", "path": "/hello?atyp=3"})
        finally:
            await local_client.stop()
            await proxy_runner.cleanup()
            await target_runner.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
