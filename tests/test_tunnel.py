from __future__ import annotations

import asyncio
import json
import os
import shlex
import ssl
import subprocess
import tempfile
import threading
import unittest
from base64 import b64decode, b64encode
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from http.client import parse_headers
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import httpx
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

from guild_connector.__main__ import _load_config, _run
from guild_connector.connector import PrivateConnector
from guild_connector.forward_proxy import ForwardProxy, ProxyCredentialsError
from guild_connector.identity import Identity
from guild_connector.memory import MemoryBudget, MemoryReader, MemorySnapshot
from guild_connector.models import Destination, ProtocolError
from guild_connector.tunnel_client import TunnelClient


@asynccontextmanager
async def loopback_proxy(routes, record, *, tls=None, authorization=None):
    async def relay(reader, writer):
        try:
            while chunk := await reader.read(65536):
                writer.write(chunk)
                await writer.drain()
        finally:
            writer.close()

    async def connect(reader, writer):
        try:
            headers = await reader.readuntil(b"\r\n\r\n")
            method, authority, _ = headers.split(b"\r\n", 1)[0].decode().split()
            record((method, authority, headers))
            fields = parse_headers(BytesIO(headers.split(b"\r\n", 1)[1]))
            if authorization and fields.get("Proxy-Authorization") != authorization():
                writer.write(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b'Proxy-Authenticate: Basic realm="test"\r\nContent-Length: 0\r\n\r\n'
                )
                await writer.drain()
                return
            if method != "CONNECT" or authority not in routes:
                writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                await writer.drain()
                return
            upstream, peer = await asyncio.open_connection(
                "127.0.0.1", routes[authority]
            )
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(relay(reader, peer), relay(upstream, writer))
        finally:
            writer.close()

    async with await asyncio.start_server(connect, "127.0.0.1", 0, ssl=tls) as proxy:
        scheme = "https" if tls else "http"
        yield f"{scheme}://127.0.0.1:{proxy.sockets[0].getsockname()[1]}"


class TunnelTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = tempfile.TemporaryDirectory(prefix="guild-connector-tls-")
        cls.cert = Path(cls.files.name) / "cert.pem"
        cls.key = Path(cls.files.name) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout",
                str(cls.key),
                "-out",
                str(cls.cert),
            ],
            check=True,
            capture_output=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls.files.cleanup()

    async def asyncSetUp(self):
        self.requests = []
        requests = self.requests
        self.service_auth = []
        service_auth = self.service_auth
        self.release_slow = threading.Event()
        self.slow_started = threading.Event()
        release_slow, slow_started = self.release_slow, self.slow_started

        class LocalService(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                service_auth.append(
                    (
                        self.headers.get("Authorization"),
                        self.headers.get("Proxy-Authorization"),
                    )
                )
                if self.path == "/stream":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    self.wfile.write(b"data: first\n\n")
                    self.wfile.flush()
                    slow_started.set()
                    release_slow.wait(timeout=5)
                    self.wfile.write(b"data: second\n\n")
                    self.wfile.flush()
                    return
                if self.path == "/slow":
                    slow_started.set()
                    release_slow.wait(timeout=5)
                data = self.path.encode()
                if self.path == "/large":
                    data = b"x" * (12 * 1024 * 1024)
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_POST(self):
                requests.append(self.path)
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(201)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), LocalService)
        self.http_thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.http_thread.start()
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(self.cert, self.key)

    async def asyncTearDown(self):
        self.release_slow.set()
        await asyncio.to_thread(self.http.shutdown)
        self.http.server_close()
        self.http_thread.join()

    def request(self, path):
        return {
            "type": "request",
            "id": str(uuid4()),
            "target_id": "local",
            "method": "GET",
            "endpoint": path,
            "query": None,
            "headers": {},
            "body_base64": "",
            "expires_at": (datetime.now(UTC) + timedelta(seconds=20)).isoformat(),
            "timeout": {"connect": 30, "read": 30, "write": 30, "pool": 30},
        }

    def connector(
        self,
        port,
        ca_file=None,
        rotated=None,
        credential=None,
        memory_budget=None,
        destinations=None,
        destination_ca=None,
    ):
        if destinations is None:
            destinations = {
                "local": Destination(
                    "local", f"http://127.0.0.1:{self.http.server_port}"
                )
            }
        return PrivateConnector(
            tunnel=TunnelClient(
                base_url=f"https://127.0.0.1:{port}",
                ca_file=ca_file or str(self.cert),
                credential=credential or self.credential,
                rotated=rotated,
                target_names=tuple(destinations),
                memory_budget=memory_budget
                or MemoryBudget(
                    lambda: MemorySnapshot(512 * 1024 * 1024, 512 * 1024 * 1024)
                ),
            ),
            destinations=destinations,
            destination_ca=destination_ca,
        )

    async def test_forward_proxy_carries_enrollment_renewal_and_tunnel_only(self):
        with ThreadingHTTPServer(
            ("127.0.0.1", 0), self.http.RequestHandlerClass
        ) as https:
            https.socket = self.tls.wrap_socket(https.socket, server_side=True)
            thread = threading.Thread(target=https.serve_forever, daemon=True)
            thread.start()
            try:
                for scheme, auth in (
                    (None, False),
                    ("http", False),
                    ("https", False),
                    ("http", True),
                    ("https", True),
                ):
                    with self.subTest(scheme=scheme, auth=auth):
                        await self.check_forward_proxy(scheme, https.server_port, auth)
            finally:
                await asyncio.to_thread(https.shutdown)
                thread.join()

    async def check_forward_proxy(self, scheme, https_port, auth):
        connections, ambient_hits, api_calls = [], [], []
        credentials = {"username": "proxy-user@office", "password": "tést:/?#@%2F+ x"}

        def basic_auth():
            pair = f"{credentials['username']}:{credentials['password']}".encode()
            return "Basic " + b64encode(pair).decode("ascii")

        enrollment_auth = basic_auth() if auth else None
        sessions = asyncio.Queue()
        allow_renewal = asyncio.Event()
        tunnel_id = str(uuid4())

        async def gateway(socket):
            await sessions.put(socket)
            await socket.wait_closed()

        async def api(reader, writer):
            try:
                request = await reader.readuntil(b"\r\n\r\n")
                first, headers = request.split(b"\r\n", 1)
                action = first.split()[1].decode().rsplit("/", 1)[-1]
                headers = parse_headers(BytesIO(headers))
                await reader.readexactly(int(headers.get("Content-Length", 0)))
                api_calls.append(
                    (
                        action,
                        headers["Authorization"],
                        headers.get("Proxy-Authorization"),
                    )
                )
                if auth and action == "enroll":
                    credentials["password"] = "rotated:/?#@%5B"
                    secret.write_text(json.dumps(credentials))
                if action == "renew":
                    await allow_renewal.wait()
                expires_in = timedelta(days=1 if action == "enroll" else 90)
                body = json.dumps(
                    {
                        "status": "issued",
                        "tunnel_id": tunnel_id,
                        "connector_token": f"fixture-{action}",
                        "expires_at": (datetime.now(UTC) + expires_in).isoformat(),
                        "gateway_url": gateway_url,
                    }
                ).encode()
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
            finally:
                writer.close()

        async with asyncio.timeout(12), AsyncExitStack() as stack:
            ws = await stack.enter_async_context(
                serve(
                    gateway,
                    "127.0.0.1",
                    0,
                    ssl=self.tls,
                    subprotocols=["guild-tunnel-v5"],
                )
            )
            control = await stack.enter_async_context(
                await asyncio.start_server(api, "127.0.0.1", 0, ssl=self.tls)
            )
            api_port = control.sockets[0].getsockname()[1]
            ws_port = ws.sockets[0].getsockname()[1]
            api_host, ws_host = f"localhost:{api_port}", f"localhost:{ws_port}"
            gateway_url = f"https://{ws_host}"
            proxy = await stack.enter_async_context(
                loopback_proxy(
                    {api_host: api_port, ws_host: ws_port},
                    connections.append,
                    tls=self.tls if scheme == "https" else None,
                    authorization=basic_auth if auth else None,
                )
            )
            ambient = await stack.enter_async_context(
                loopback_proxy({}, ambient_hits.append)
            )
            env = {key: ambient for key in ("http_proxy", "https_proxy", "wss_proxy")}
            stack.enter_context(
                patch.dict(
                    os.environ,
                    env
                    | {
                        "no_proxy": "",
                        "NO_PROXY": "",
                        "SSL_CERT_FILE": str(self.cert),
                    },
                )
            )
            stack.enter_context(
                patch.object(
                    MemoryReader,
                    "snapshot",
                    return_value=MemorySnapshot(512 << 20, 512 << 20),
                )
            )
            folder = stack.enter_context(tempfile.TemporaryDirectory())
            identity = Identity.create(
                str(uuid4()), f"https://{api_host}", "fixture-enrollment"
            )
            settings = {
                "connector_id": identity.connector_id,
                "identity_directory": folder,
                "control_plane_url": identity.control_plane_url,
                "control_plane_ca": str(self.cert),
                "gateway_ca": str(self.cert),
                "destinations": {
                    "http": f"http://127.0.0.1:{self.http.server_port}",
                    "https": {
                        "url": f"https://127.0.0.1:{https_port}",
                        "ca_file": str(self.cert),
                    },
                },
            }
            if scheme:
                settings["forward_proxy"] = proxy
            if auth:
                secret = Path(folder) / "proxy-credentials.json"
                secret.write_text(json.dumps(credentials))
                settings["forward_proxy_credentials_file"] = str(secret)
            path = Path(folder) / "connector.json"
            path.write_text(json.dumps(settings))
            config, destinations, directory = _load_config(path)
            task = asyncio.create_task(
                _run(identity, directory, destinations, config, enroll=False)
            )
            try:
                socket = await sessions.get()
                self.assertEqual(
                    socket.request.headers["Authorization"], "Bearer fixture-enroll"
                )
                self.assertNotIn("Proxy-Authorization", socket.request.headers)
                self.assertEqual(json.loads(await socket.recv())["type"], "hello")
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 1}
                    )
                )
                self.requests.clear()
                self.service_auth.clear()
                for target in ("http", "https"):
                    for stream in (False, True):
                        await self.check_private_call(socket, target, stream)
                self.assertEqual(self.requests, ["/http", "/http", "/https", "/https"])
                self.assertEqual(
                    self.service_auth, [("Bearer service-fixture", None)] * 4
                )
                allow_renewal.set()
                renewed = json.loads(await socket.recv())
                self.assertEqual(renewed["type"], "authenticate")
                self.assertEqual(renewed["token"], "fixture-renew")
            finally:
                allow_renewal.set()
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

        expected_hosts = [api_host, api_host, ws_host] if scheme else []
        self.assertCountEqual([host for _, host, _ in connections], expected_hosts)
        observed_auth = []
        for method, _, headers in connections:
            self.assertEqual(method, "CONNECT")
            fields = parse_headers(BytesIO(headers.split(b"\r\n", 1)[1]))
            self.assertNotIn("Authorization", fields)
            observed_auth.append(fields.get("Proxy-Authorization"))
        subsequent_auth = basic_auth() if auth else None
        self.assertEqual(
            observed_auth,
            [enrollment_auth, subsequent_auth, subsequent_auth] if scheme else [],
        )
        self.assertEqual(ambient_hits, [])
        self.assertEqual(
            api_calls,
            [
                ("enroll", "Bearer fixture-enrollment", None),
                ("renew", "Bearer fixture-enroll", None),
            ],
        )

    async def check_private_call(self, socket, target, stream):
        path = f"/{target}"
        call = self.request(path) | {"target_id": target, "stream_response": stream}
        call["headers"] = {"Authorization": "Bearer service-fixture"}
        await socket.send(json.dumps(call))
        self.assertEqual(json.loads(await socket.recv())["type"], "ack")
        response = json.loads(await socket.recv())
        self.assertEqual(response["response_status"], 200)
        if stream:
            response = json.loads(await socket.recv())
            self.assertEqual(json.loads(await socket.recv())["type"], "response_end")
        self.assertEqual(b64decode(response["response_body_base64"]), path.encode())

    async def test_refused_forward_proxy_does_not_fall_back_to_direct(self):
        for auth in (False, True):
            with self.subTest(auth=auth):
                await self.check_refused_proxy(auth)

    async def check_refused_proxy(self, auth):
        direct_connections = []
        attempts = asyncio.Queue()
        required_header = "Basic " + b64encode(b"required:password").decode("ascii")

        def record_direct(reader, writer):
            direct_connections.append(writer.get_extra_info("peername"))
            writer.close()

        async with (
            asyncio.timeout(5),
            await asyncio.start_server(record_direct, "127.0.0.1", 0) as origin,
            loopback_proxy(
                {},
                attempts.put_nowait,
                authorization=(lambda: required_header) if auth else None,
            ) as proxy,
        ):
            host = f"localhost:{origin.sockets[0].getsockname()[1]}"
            settings = {"forward_proxy": proxy}
            if auth:
                folder = self.enterContext(tempfile.TemporaryDirectory())
                secret = Path(folder) / "proxy-credentials.json"
                secret.write_text(
                    json.dumps({"username": "wrong", "password": "fixture-password"})
                )
                settings["forward_proxy_credentials_file"] = str(secret)
            forward_proxy = ForwardProxy.from_config(settings)
            identity = Identity.create(
                str(uuid4()), f"https://{host}", "fixture-enrollment"
            )
            with self.assertRaisesRegex(httpx.ProxyError, "407" if auth else "403"):
                await identity.issue(Path(self.files.name), forward_proxy=forward_proxy)
            self.assertEqual((await attempts.get())[:2], ("CONNECT", host))

            connector = PrivateConnector(
                tunnel=TunnelClient(
                    base_url=f"https://{host}",
                    credential=self.credential,
                    forward_proxy=forward_proxy,
                ),
                destinations={},
            )
            stop = asyncio.Event()
            task = asyncio.create_task(connector.run_forever(stop))
            try:
                self.assertEqual((await attempts.get())[:2], ("CONNECT", host))
            finally:
                stop.set()
                await task
        self.assertEqual(direct_connections, [])

    async def test_invalid_proxy_secret_does_not_contact_the_proxy(self):
        connections = []
        async with loopback_proxy({}, connections.append) as proxy:
            with tempfile.TemporaryDirectory() as folder:
                directory = Path(folder)
                file = directory / "proxy-credentials.json"
                forward_proxy = ForwardProxy.from_config(
                    {
                        "forward_proxy": proxy,
                        "forward_proxy_credentials_file": str(file),
                    }
                )
                identity = Identity.create(
                    str(uuid4()), f"https://127.0.0.1:{self.http.server_port}", "grant"
                )
                for contents in (
                    None,
                    b"\xff",
                    b"invalid-json-fixture",
                    b"[]",
                    b'{"username":"missing-password"}',
                    b'{"username":"bad:name","password":"secret-fixture"}',
                    b'{"username":"user","password":"secret-fixture\\n"}',
                ):
                    with self.subTest(contents=contents):
                        if contents is not None:
                            file.write_bytes(contents)
                        with self.assertRaises(ProxyCredentialsError) as raised:
                            await identity.issue(directory, forward_proxy=forward_proxy)
                        self.assertNotIn("fixture", str(raised.exception))
        self.assertEqual(connections, [])

    async def test_destination_tls_metadata_scan(self):
        root = Path(self.files.name)

        def openssl(command):
            subprocess.run(
                ["openssl", *shlex.split(command)],
                cwd=root,
                check=True,
                capture_output=True,
            )

        openssl(
            "req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Metadata test CA' "
            "-keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE "
            "-addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash"
        )
        openssl(
            "req -new -newkey rsa:2048 -nodes -subj /CN=localhost -keyout onefs.key -out onefs.csr"
        )
        listing = b'{"children":[{"name":"sample"}]}'
        scans = []

        class MetadataHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                scans.append(
                    (self.path, self.connection.version(), self.connection.cipher()[0])
                )
                self.send_response(200)
                self.send_header("Content-Length", str(len(listing)))
                self.end_headers()
                self.wfile.write(listing)

            def log_message(self, format, *args):
                pass

        def serve_with_leaf(authority_key_id):
            (root / "leaf.cnf").write_text(
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n"
                "subjectKeyIdentifier=hash\n"
                f"authorityKeyIdentifier={authority_key_id}\n"
            )
            openssl(
                "x509 -req -in onefs.csr -CA ca.pem -CAkey ca.key -CAcreateserial "
                "-days 1 -sha256 -extfile leaf.cnf -out onefs.pem"
            )
            legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            legacy.load_cert_chain(root / "onefs.pem", root / "onefs.key")
            legacy.minimum_version = ssl.TLSVersion.TLSv1
            legacy.maximum_version = ssl.TLSVersion.TLSv1
            legacy.set_ciphers("AES256-SHA:@SECLEVEL=0")
            nas = ThreadingHTTPServer(("127.0.0.1", 0), MetadataHandler)
            nas.socket = legacy.wrap_socket(nas.socket, server_side=True)
            thread = threading.Thread(target=nas.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join)
            self.addCleanup(nas.server_close)
            self.addAsyncCleanup(asyncio.to_thread, nas.shutdown)
            return nas.server_port

        port = serve_with_leaf("keyid:always")
        missing_aki_port = serve_with_leaf("none")
        origin = f"https://localhost:{port}"
        ca_file = str(root / "ca.pem")
        target = {"url": origin, "tls_profile": "tls10_aes_sha", "ca_file": ca_file}
        config = root / "connector.json"
        config.write_text(
            json.dumps(
                {
                    "connector_id": str(uuid4()),
                    "control_plane_url": "https://guild.test",
                    "identity_directory": str(root),
                    "destinations": {
                        "archive": target,
                        "modern": {"url": origin, "ca_file": ca_file},
                        "shared-ca": {"url": origin, "tls_profile": "tls10_aes_sha"},
                        "untrusted": target | {"ca_file": str(self.cert)},
                        "wrong-host": target | {"url": f"https://127.0.0.1:{port}"},
                        "missing-aki": target
                        | {"url": f"https://localhost:{missing_aki_port}"},
                        "ordinary": origin,
                    },
                }
            )
        )
        _, destinations, _ = _load_config(config)
        finished = asyncio.get_running_loop().create_future()
        stop = asyncio.Event()

        async def gateway(socket):
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 1}
                    )
                )
                for target_id in [
                    "archive",
                    "shared-ca",
                    "modern",
                    "untrusted",
                    "wrong-host",
                    "missing-aki",
                    "ordinary",
                    "unregistered",
                    "archive",
                ]:
                    scan = self.request("/namespace/ifs/data/") | {
                        "target_id": target_id,
                        "query": "detail=default&limit=1",
                    }
                    await socket.send(json.dumps(scan))
                    self.assertEqual(json.loads(await socket.recv())["type"], "ack")
                    result = json.loads(await socket.recv())
                    if target_id in {"archive", "shared-ca"}:
                        self.assertEqual(result["response_status"], 200)
                        self.assertEqual(
                            b64decode(result["response_body_base64"]), listing
                        )
                    elif target_id == "unregistered":
                        self.assertEqual(
                            result,
                            {
                                "type": "error",
                                "id": scan["id"],
                                "error_code": "unknown_target",
                            },
                        )
                    else:
                        self.assertEqual(
                            result.get("error_code"), "local_forward_error", target_id
                        )
                stream = self.request("/namespace/ifs/data/") | {
                    "target_id": "archive",
                    "query": "detail=default&limit=1",
                    "stream_response": True,
                }
                await socket.send(json.dumps(stream))
                self.assertEqual(json.loads(await socket.recv())["type"], "ack")
                header = json.loads(await socket.recv())
                self.assertEqual(
                    (header["type"], header["response_status"]), ("response_start", 200)
                )
                chunk = json.loads(await socket.recv())
                self.assertEqual(b64decode(chunk["response_body_base64"]), listing)
                self.assertEqual(
                    json.loads(await socket.recv())["type"], "response_end"
                )
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        async with serve(
            gateway, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            connector = self.connector(
                server.sockets[0].getsockname()[1],
                destinations=destinations,
                destination_ca=ca_file,
            )
            destinations["unregistered"] = Destination(
                "unregistered", origin, "tls10_aes_sha", ca_file
            )
            task = asyncio.create_task(connector.run_forever(stop))
            try:
                await asyncio.wait_for(finished, 8)
            finally:
                stop.set()
                await asyncio.wait_for(task, 3)
        self.assertEqual(
            scans,
            [("/namespace/ifs/data/?detail=default&limit=1", "TLSv1", "AES256-SHA")]
            * 4,
        )

    def credential(self):
        return "test-credential", datetime.now(UTC) + timedelta(minutes=5)

    async def test_gateway_upgrade_and_rollback_preserve_forwarding_and_streaming(self):
        stop = asyncio.Event()
        completed = asyncio.get_running_loop().create_future()
        versions = []

        def select_protocol(_connection, offered):
            return "guild-tunnel-v5" if len(versions) == 1 else None

        async def handler(socket):
            try:
                version = 5 if socket.subprotocol else 4
                hello = json.loads(await socket.recv())
                self.assertEqual(hello["protocol_version"], version)
                self.assertEqual(
                    socket.request.headers["Authorization"], "Bearer test-credential"
                )
                versions.append(version)
                await socket.send(
                    json.dumps(
                        {
                            "type": "ready",
                            "protocol_version": version,
                            "max_in_flight": 2,
                        }
                    )
                )
                if version == 5:
                    request_id = str(uuid4())
                    await socket.send(
                        json.dumps({"type": "list_targets", "id": request_id})
                    )
                    self.assertEqual(
                        json.loads(await socket.recv())["names"], ["local"]
                    )
                buffered = self.request("/buffered")
                await socket.send(json.dumps(buffered))
                self.assertEqual(json.loads(await socket.recv())["type"], "ack")
                response = json.loads(await socket.recv())
                self.assertEqual(response["type"], "response")
                self.assertEqual(
                    b64decode(response["response_body_base64"]), b"/buffered"
                )
                request = self.request("/fast")
                request["stream_response"] = True
                await socket.send(json.dumps(request))
                frames = []
                while not frames or frames[-1]["type"] != "response_end":
                    frames.append(json.loads(await asyncio.wait_for(socket.recv(), 3)))
                self.assertEqual(
                    [frame["type"] for frame in frames],
                    ["ack", "response_start", "response_chunk", "response_end"],
                )
                self.assertEqual(b64decode(frames[2]["response_body_base64"]), b"/fast")
                if len(versions) == 3:
                    completed.set_result(None)
                    await stop.wait()
            except Exception as error:
                if not completed.done():
                    completed.set_exception(error)

        async with serve(
            handler,
            "127.0.0.1",
            0,
            ssl=self.tls,
            subprotocols=["guild-tunnel-v5"],
            select_subprotocol=select_protocol,
        ) as server:
            task = asyncio.create_task(
                self.connector(server.sockets[0].getsockname()[1]).run_forever(stop)
            )
            try:
                await asyncio.wait_for(completed, 12)
                self.assertEqual(versions, [4, 5, 4])
            finally:
                stop.set()
                await asyncio.wait_for(task, 3)

    async def test_protocol_rejection_does_not_trigger_downgrade(self):
        stop = asyncio.Event()
        versions = []

        async def handler(socket):
            versions.append(json.loads(await socket.recv())["protocol_version"])
            await socket.close(code=1008, reason="protocol rejected")

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            with self.assertRaisesRegex(
                ProtocolError, "rejected the connector protocol"
            ):
                await asyncio.wait_for(
                    self.connector(server.sockets[0].getsockname()[1]).run_forever(
                        stop
                    ),
                    3,
                )
        self.assertEqual(versions, [5])

    async def test_live_target_listing_uses_configured_names(self):
        stop = asyncio.Event()
        reported = asyncio.get_running_loop().create_future()
        request_id = str(uuid4())

        async def handler(socket):
            await socket.recv()
            await socket.send(
                json.dumps({"type": "ready", "protocol_version": 5, "max_in_flight": 2})
            )
            await socket.send(
                json.dumps(
                    {"type": "list_targets", "id": request_id, "future_option": True}
                )
            )
            response = json.loads(await socket.recv())
            await socket.send(json.dumps({"type": "ping", "nonce": "still-open"}))
            heartbeat = json.loads(await socket.recv())
            reported.set_result((response, heartbeat))
            await stop.wait()

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            task = asyncio.create_task(
                self.connector(server.sockets[0].getsockname()[1]).run_forever(stop)
            )
            try:
                assert await asyncio.wait_for(reported, 3) == (
                    {"type": "targets", "id": request_id, "names": ["local"]},
                    {"type": "pong", "nonce": "still-open"},
                )
                self.assertEqual(self.requests, [])
            finally:
                stop.set()
                await asyncio.wait_for(task, 3)

    async def test_target_listing_after_expiry_closes_without_names(self):
        stop = asyncio.Event()
        finished = asyncio.get_running_loop().create_future()
        initial = datetime.now(UTC)
        expiry = initial + timedelta(minutes=1)

        class Clock(datetime):
            current = initial

            @classmethod
            def now(cls, tz=None):
                return cls.current

        async def handler(socket):
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 2}
                    )
                )
                await socket.send(json.dumps({"type": "ping", "nonce": "ready"}))
                self.assertEqual(json.loads(await socket.recv())["type"], "pong")
                Clock.current = expiry
                await socket.send(
                    json.dumps({"type": "list_targets", "id": str(uuid4())})
                )
                with self.assertRaises(ConnectionClosed):
                    await socket.recv()
                finished.set_result(None)
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        with patch("guild_connector.tunnel_client.datetime", Clock):
            async with serve(
                handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
            ) as server:
                connector = self.connector(
                    server.sockets[0].getsockname()[1],
                    credential=lambda: ("token", expiry),
                )
                task = asyncio.create_task(connector.run_forever(stop))
                try:
                    with self.assertLogs(
                        "guild_connector.tunnel_client", level="WARNING"
                    ):
                        await asyncio.wait_for(finished, 3)
                finally:
                    stop.set()
                    await asyncio.wait_for(task, 3)

    async def test_target_listing_uses_acknowledged_renewal_expiry(self):
        stop, rotated = asyncio.Event(), asyncio.Event()
        finished = asyncio.get_running_loop().create_future()
        initial = datetime.now(UTC)
        old_expiry = initial + timedelta(minutes=1)
        new_expiry = initial + timedelta(minutes=5)
        credential = ["old", old_expiry]
        request_id = str(uuid4())

        class Clock(datetime):
            current = initial

            @classmethod
            def now(cls, tz=None):
                return cls.current

        async def handler(socket):
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 2}
                    )
                )
                credential[:] = ["new", new_expiry]
                rotated.set()
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {"type": "authenticate", "token": "new"},
                )
                await socket.send(
                    json.dumps(
                        {"type": "authenticated", "expires_at": new_expiry.isoformat()}
                    )
                )
                await socket.send(json.dumps({"type": "ping", "nonce": "renewed"}))
                self.assertEqual(json.loads(await socket.recv())["type"], "pong")
                Clock.current = old_expiry
                await socket.send(
                    json.dumps({"type": "list_targets", "id": request_id})
                )
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {"type": "targets", "id": request_id, "names": ["local"]},
                )
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        with patch("guild_connector.tunnel_client.datetime", Clock):
            async with serve(
                handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
            ) as server:
                connector = self.connector(
                    server.sockets[0].getsockname()[1],
                    rotated=rotated,
                    credential=lambda: tuple(credential),
                )
                task = asyncio.create_task(connector.run_forever(stop))
                try:
                    await asyncio.wait_for(finished, 3)
                finally:
                    stop.set()
                    await asyncio.wait_for(task, 3)

    async def test_target_listing_rejects_invalid_ids(self):
        for request in (
            {"type": "list_targets"},
            {"type": "list_targets", "id": "not-a-uuid", "future_option": True},
            {"type": "list_targets", "id": None},
        ):
            with self.subTest(request=request):
                stop = asyncio.Event()

                async def handler(socket):
                    await socket.recv()
                    await socket.send(
                        json.dumps(
                            {"type": "ready", "protocol_version": 5, "max_in_flight": 2}
                        )
                    )
                    await socket.send(json.dumps(request))
                    await socket.wait_closed()

                async with serve(
                    handler,
                    "127.0.0.1",
                    0,
                    ssl=self.tls,
                    subprotocols=["guild-tunnel-v5"],
                ) as server:
                    with self.assertRaisesRegex(
                        ProtocolError, "Invalid target list request ID"
                    ):
                        await asyncio.wait_for(
                            self.connector(
                                server.sockets[0].getsockname()[1]
                            ).run_forever(stop),
                            3,
                        )

    async def test_large_target_list_does_not_disconnect_tunnel(self):
        await self.check_target_list_limit(
            tuple(f"private-name-{i}" for i in range(2049))
        )

    async def test_large_encoded_target_list_does_not_disconnect_tunnel(self):
        await self.check_target_list_limit(("private-name-" + "x" * (4 * 1024 * 1024),))

    async def check_target_list_limit(self, names):
        stop = asyncio.Event()
        reported = asyncio.get_running_loop().create_future()
        request_id = str(uuid4())

        async def handler(socket):
            await socket.recv()
            await socket.send(
                json.dumps({"type": "ready", "protocol_version": 5, "max_in_flight": 2})
            )
            await socket.send(json.dumps({"type": "list_targets", "id": request_id}))
            response = json.loads(await socket.recv())
            await socket.send(json.dumps({"type": "ping", "nonce": "still-open"}))
            heartbeat = json.loads(await socket.recv())
            reported.set_result((response, heartbeat))
            await stop.wait()

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            connector = PrivateConnector(
                tunnel=TunnelClient(
                    base_url=f"https://127.0.0.1:{port}",
                    ca_file=str(self.cert),
                    credential=self.credential,
                    target_names=names,
                ),
                destinations={},
            )
            task = asyncio.create_task(connector.run_forever(stop))
            try:
                with self.assertLogs(
                    "guild_connector.tunnel_client", level="WARNING"
                ) as logs:
                    assert await asyncio.wait_for(reported, 3) == (
                        {
                            "type": "error",
                            "id": request_id,
                            "error_code": "targets_unavailable",
                        },
                        {"type": "pong", "nonce": "still-open"},
                    )
                encoded_size = len(
                    json.dumps(
                        {"type": "targets", "id": request_id, "names": names}
                    ).encode()
                )
                self.assertEqual(len(logs.records), 1)
                message = logs.records[0].getMessage()
                self.assertIn(f"{len(names)} targets", message)
                self.assertIn(f"{encoded_size} bytes", message)
                self.assertNotIn("private-name", message)
            finally:
                stop.set()
                await asyncio.wait_for(task, 3)

    async def test_gateway_base_url_preserves_optional_path_and_query(self):
        for scheme in ("https", "wss"):
            for path, query in (
                ("", ""),
                ("", "region=us"),
                ("/", ""),
                ("/api", ""),
                ("/v1/", ""),
                ("/proxy/connectors/", ""),
                ("/proxy/connectors/", "region=us&hint=a%2Fb&region=eu"),
            ):
                with self.subTest(scheme=scheme, path=path, query=query):
                    stop = asyncio.Event()
                    connected = asyncio.get_running_loop().create_future()

                    async def handler(socket):
                        try:
                            await socket.recv()
                            await socket.send(
                                json.dumps(
                                    {
                                        "type": "ready",
                                        "protocol_version": 5,
                                        "max_in_flight": 1,
                                    }
                                )
                            )
                            connected.set_result(
                                (
                                    socket.request.path,
                                    socket.request.headers["Authorization"],
                                )
                            )
                            await stop.wait()
                        except Exception as error:
                            if not connected.done():
                                connected.set_exception(error)

                    async with serve(
                        handler,
                        "127.0.0.1",
                        0,
                        ssl=self.tls,
                        subprotocols=["guild-tunnel-v5"],
                    ) as server:
                        port = server.sockets[0].getsockname()[1]
                        connector = PrivateConnector(
                            tunnel=TunnelClient(
                                base_url=(
                                    f"{scheme}://127.0.0.1:{port}{path}"
                                    f"{'?' + query if query else ''}"
                                ),
                                ca_file=str(self.cert),
                                credential=self.credential,
                            ),
                            destinations={},
                        )
                        task = asyncio.create_task(connector.run_forever(stop))
                        try:
                            observed_path, authorization = await asyncio.wait_for(
                                connected, 3
                            )
                            self.assertEqual(
                                observed_path,
                                f"{path.rstrip('/')}/tunnel"
                                f"{'?' + query if query else ''}",
                            )
                            self.assertEqual(authorization, "Bearer test-credential")
                        finally:
                            stop.set()
                            await asyncio.wait_for(task, 3)

    def test_gateway_base_url_rejects_insecure_or_ambiguous_urls(self):
        for base_url in (
            "http://gateway.test",
            "ws://gateway.test",
            "https:///tunnel",
            "https://user:password@gateway.test",
            "https://@gateway.test",
            "https://gateway.test#fragment",
            "https://gateway.test/path?region=us#fragment",
            "https://gateway.test/path?region=us\n",
        ):
            with self.subTest(base_url=base_url):
                with self.assertRaisesRegex(ProtocolError, "Gateway URL"):
                    TunnelClient(
                        base_url=base_url,
                        ca_file=str(self.cert),
                        credential=self.credential,
                    )

    async def test_gateway_cannot_raise_fixed_safety_ceiling(self):
        async def handler(socket):
            await socket.recv()
            await socket.send(
                json.dumps(
                    {
                        "type": "ready",
                        "protocol_version": 5,
                        "max_in_flight": 4097,
                    }
                )
            )
            await socket.wait_closed()

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            connector = self.connector(server.sockets[0].getsockname()[1])
            with self.assertRaisesRegex(ProtocolError, "handshake"):
                await asyncio.wait_for(connector.run_forever(asyncio.Event()), 3)
        self.assertEqual(self.requests, [])

    async def test_client_uses_negotiated_lower_capacity(self):
        slow, fast = self.request("/slow"), self.request("/fast")

        async def handler(socket):
            hello = json.loads(await socket.recv())
            self.assertEqual(hello["max_in_flight"], 4096)
            await socket.send(
                json.dumps({"type": "ready", "protocol_version": 5, "max_in_flight": 1})
            )
            await socket.send(json.dumps(slow))
            self.assertEqual(json.loads(await socket.recv())["type"], "ack")
            self.assertTrue(await asyncio.to_thread(self.slow_started.wait, 2))
            await socket.send(json.dumps(fast))
            await socket.wait_closed()

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            try:
                connector = self.connector(server.sockets[0].getsockname()[1])
                with self.assertRaisesRegex(
                    ProtocolError, "exceeded negotiated request capacity"
                ):
                    await asyncio.wait_for(connector.run_forever(asyncio.Event()), 3)
            finally:
                self.release_slow.set()
        self.assertEqual(self.requests, ["/slow"])

    async def test_legacy_handshake_is_rejected_without_forwarding(self):
        async def handler(socket):
            await socket.recv()
            await socket.send(
                json.dumps({"type": "ready", "protocol_version": 1, "max_in_flight": 2})
            )
            await socket.wait_closed()

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            connector = self.connector(server.sockets[0].getsockname()[1])
            with self.assertRaisesRegex(
                ProtocolError, "Invalid Guild tunnel gateway connection handshake"
            ):
                await asyncio.wait_for(connector.run_forever(asyncio.Event()), 3)
            self.assertEqual(self.requests, [])

    async def test_token_refresh_keeps_requests_and_same_connection_alive(self):
        stop, rotated = asyncio.Event(), asyncio.Event()
        refreshed = asyncio.get_running_loop().create_future()
        connections = 0
        request = self.request("/slow")
        credential = ["old-credential", datetime.now(UTC) + timedelta(minutes=1)]

        async def handler(socket):
            nonlocal connections
            connections += 1
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 2}
                    )
                )
                await socket.send(json.dumps(request))
                self.assertEqual(json.loads(await socket.recv())["type"], "ack")
                self.assertTrue(await asyncio.to_thread(self.slow_started.wait, 2))
                credential[:] = [
                    "new-credential",
                    datetime.now(UTC) + timedelta(minutes=5),
                ]
                rotated.set()
                auth = json.loads(await socket.recv())
                self.assertEqual(
                    auth, {"type": "authenticate", "token": "new-credential"}
                )
                await socket.send(
                    json.dumps(
                        {
                            "type": "authenticated",
                            "expires_at": credential[1].isoformat(),
                        }
                    )
                )
                await socket.send(
                    json.dumps({"type": "ping", "nonce": "during-renewal"})
                )
                self.assertEqual(json.loads(await socket.recv())["type"], "pong")
                self.release_slow.set()
                self.assertEqual(json.loads(await socket.recv())["type"], "response")
                refreshed.set_result(None)
                await stop.wait()
            except Exception as error:
                if not refreshed.done():
                    refreshed.set_exception(error)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            task = asyncio.create_task(
                self.connector(
                    server.sockets[0].getsockname()[1],
                    rotated=rotated,
                    credential=lambda: tuple(credential),
                ).run_forever(stop)
            )
            try:
                await asyncio.wait_for(refreshed, 4)
                self.assertEqual(self.requests, ["/slow"])
                self.assertEqual(connections, 1)
                self.assertFalse(rotated.is_set())
            finally:
                stop.set()
                await asyncio.wait_for(task, 2)

    async def test_tls_socket_pushes_concurrent_requests_and_heartbeats(self):
        finished = asyncio.get_running_loop().create_future()
        stop = asyncio.Event()
        slow, fast = self.request("/slow"), self.request("/fast")

        async def handler(socket):
            try:
                self.assertFalse(socket.transport.get_extra_info("peercert"))
                self.assertEqual(
                    socket.request.headers["Authorization"],
                    "Bearer test-credential",
                )
                hello = json.loads(await socket.recv())
                self.assertEqual(
                    hello,
                    {"type": "hello", "protocol_version": 5, "max_in_flight": 4096},
                )
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 2}
                    )
                )
                await socket.send(json.dumps(slow))
                await socket.send(json.dumps(fast))
                await socket.send(json.dumps({"type": "ping", "nonce": "live"}))
                responses, acknowledgements, pong = [], set(), False
                while len(responses) < 2 or not pong:
                    frame = json.loads(await asyncio.wait_for(socket.recv(), 3))
                    if frame["type"] == "ack":
                        acknowledgements.add(frame["id"])
                    elif frame["type"] == "pong":
                        self.assertEqual(frame["nonce"], "live")
                        pong = True
                    else:
                        self.assertEqual(frame["type"], "response")
                        self.assertIn(frame["id"], acknowledgements)
                        responses.append(frame)
                        self.release_slow.set()
                self.assertEqual(
                    [frame["id"] for frame in responses], [fast["id"], slow["id"]]
                )
                self.assertEqual(
                    b64decode(responses[0]["response_body_base64"]), b"/fast"
                )
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            task = asyncio.create_task(
                self.connector(server.sockets[0].getsockname()[1]).run_forever(stop)
            )
            try:
                await asyncio.wait_for(finished, 5)
            finally:
                stop.set()
                await asyncio.wait_for(task, 3)

    async def test_stream_delivers_first_token_before_upstream_finishes(self):
        stop = asyncio.Event()
        first_chunk = asyncio.get_running_loop().create_future()
        finished = asyncio.get_running_loop().create_future()
        request = self.request("/stream")
        request["stream_response"] = True

        async def handler(socket):
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 2}
                    )
                )
                await socket.send(json.dumps(request))
                ack = json.loads(await socket.recv())
                self.assertEqual(ack, {"type": "ack", "id": request["id"]})
                start = json.loads(await socket.recv())
                self.assertEqual(start["type"], "response_start")
                self.assertEqual(start["response_status"], 200)
                self.assertEqual(
                    start["response_headers"]["content-type"], "text/event-stream"
                )
                chunk = json.loads(await socket.recv())
                self.assertEqual(chunk["type"], "response_chunk")
                self.assertEqual(
                    b64decode(chunk["response_body_base64"]), b"data: first\n\n"
                )
                first_chunk.set_result(None)
                chunk = json.loads(await socket.recv())
                self.assertEqual(chunk["type"], "response_chunk")
                self.assertEqual(
                    b64decode(chunk["response_body_base64"]), b"data: second\n\n"
                )
                end = json.loads(await socket.recv())
                self.assertEqual(end, {"type": "response_end", "id": request["id"]})
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                for future in (first_chunk, finished):
                    if not future.done():
                        future.set_exception(error)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            task = asyncio.create_task(
                self.connector(server.sockets[0].getsockname()[1]).run_forever(stop)
            )
            try:
                await asyncio.wait_for(first_chunk, 5)
                self.assertFalse(self.release_slow.is_set())
                self.release_slow.set()
                await asyncio.wait_for(finished, 5)
            finally:
                self.release_slow.set()
                stop.set()
                await asyncio.wait_for(task, 3)

    async def test_expired_credential_closes_connection_without_forwarding_or_replay(
        self,
    ):
        stop = asyncio.Event()
        closed = asyncio.get_running_loop().create_future()
        credential = ("short-credential", datetime.now(UTC) + timedelta(seconds=0.4))
        connections = 0

        async def handler(socket):
            nonlocal connections
            connections += 1
            await socket.recv()
            await socket.send(
                json.dumps({"type": "ready", "protocol_version": 5, "max_in_flight": 2})
            )
            await socket.wait_closed()
            if not closed.done():
                closed.set_result(None)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            connector = self.connector(
                server.sockets[0].getsockname()[1], credential=lambda: credential
            )
            task = asyncio.create_task(connector.run_forever(stop))
            try:
                with self.assertLogs("guild_connector.tunnel_client", level="WARNING"):
                    await asyncio.wait_for(closed, 2)
                    await asyncio.sleep(1.2)
                self.assertEqual(connections, 1)
                self.assertFalse(connector._tunnel.connected)
                self.assertEqual(self.requests, [])
            finally:
                stop.set()
                await asyncio.wait_for(task, 2)

    async def test_unsolicited_authentication_acknowledgement_is_rejected(self):
        async def handler(socket):
            await socket.recv()
            await socket.send(
                json.dumps({"type": "ready", "protocol_version": 5, "max_in_flight": 2})
            )
            await socket.send(
                json.dumps(
                    {
                        "type": "authenticated",
                        "expires_at": self.credential()[1].isoformat(),
                    }
                )
            )
            await socket.wait_closed()

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            connector = self.connector(server.sockets[0].getsockname()[1])
            with self.assertRaisesRegex(ProtocolError, "Unexpected authentication"):
                await asyncio.wait_for(connector.run_forever(asyncio.Event()), 2)
        self.assertEqual(self.requests, [])

    async def test_cancel_keeps_connection_available_for_next_request(self):
        finished = asyncio.get_running_loop().create_future()
        stop = asyncio.Event()
        slow, fast = self.request("/slow"), self.request("/fast")

        async def handler(socket):
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 1}
                    )
                )
                await socket.send(json.dumps(slow))
                self.assertEqual(json.loads(await socket.recv())["type"], "ack")
                self.assertTrue(await asyncio.to_thread(self.slow_started.wait, 2))
                await socket.send(json.dumps({"type": "cancel", "id": slow["id"]}))
                await socket.send(json.dumps(fast))
                while True:
                    frame = json.loads(await asyncio.wait_for(socket.recv(), 3))
                    if frame["type"] == "response":
                        self.assertEqual(frame["id"], fast["id"])
                        break
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            task = asyncio.create_task(
                self.connector(server.sockets[0].getsockname()[1]).run_forever(stop)
            )
            try:
                await asyncio.wait_for(finished, 5)
            finally:
                stop.set()
                await asyncio.wait_for(task, 3)

    async def test_large_response_preserves_other_requests_heartbeat_and_connection(
        self,
    ):
        finished = asyncio.get_running_loop().create_future()
        stop = asyncio.Event()
        slow, large, fast = (
            self.request("/slow"),
            self.request("/large"),
            self.request("/fast"),
        )
        connections = 0

        async def handler(socket):
            nonlocal connections
            connections += 1
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 2}
                    )
                )
                await socket.send(json.dumps(slow))
                self.assertEqual(json.loads(await socket.recv())["type"], "ack")
                self.assertTrue(await asyncio.to_thread(self.slow_started.wait, 2))
                await socket.send(json.dumps(large))
                await socket.send(json.dumps({"type": "ping", "nonce": "during-large"}))
                failed, pong, acknowledged = False, False, False
                while not (failed and pong):
                    frame = json.loads(await asyncio.wait_for(socket.recv(), 3))
                    if frame["type"] == "ack":
                        self.assertEqual(frame["id"], large["id"])
                        acknowledged = True
                    elif frame["type"] == "pong":
                        self.assertEqual(frame["nonce"], "during-large")
                        pong = True
                    else:
                        self.assertTrue(acknowledged)
                        self.assertEqual(
                            frame,
                            {
                                "type": "error",
                                "id": large["id"],
                                "error_code": "response_too_large",
                            },
                        )
                        failed = True
                self.release_slow.set()
                await socket.send(json.dumps(fast))
                responses = {}
                while len(responses) < 2:
                    frame = json.loads(await asyncio.wait_for(socket.recv(), 3))
                    if frame["type"] == "ack":
                        self.assertEqual(frame["id"], fast["id"])
                    else:
                        self.assertEqual(frame["type"], "response")
                        responses[frame["id"]] = b64decode(
                            frame["response_body_base64"]
                        )
                self.assertEqual(
                    responses, {slow["id"]: b"/slow", fast["id"]: b"/fast"}
                )
                self.assertEqual(connections, 1)
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            task = asyncio.create_task(
                self.connector(server.sockets[0].getsockname()[1]).run_forever(stop)
            )
            try:
                await asyncio.wait_for(finished, 8)
                self.assertFalse(task.done())
            finally:
                self.release_slow.set()
                stop.set()
                await asyncio.wait_for(task, 3)

    async def test_disconnect_reconnects_without_replaying_in_flight_request(self):
        finished = asyncio.get_running_loop().create_future()
        stop = asyncio.Event()
        slow, fast = self.request("/slow"), self.request("/fast")
        connections = 0

        async def handler(socket):
            nonlocal connections
            connections += 1
            number = connections
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 2}
                    )
                )
                if number == 1:
                    await socket.send(json.dumps(slow))
                    self.assertEqual(json.loads(await socket.recv())["type"], "ack")
                    self.assertTrue(await asyncio.to_thread(self.slow_started.wait, 2))
                    await socket.close(code=1011)
                    return
                self.assertEqual(number, 2)
                await socket.send(json.dumps(fast))
                while True:
                    frame = json.loads(await asyncio.wait_for(socket.recv(), 3))
                    self.assertEqual(frame["id"], fast["id"])
                    if frame["type"] == "response":
                        self.assertEqual(self.requests.count("/slow"), 1)
                        self.assertEqual(self.requests.count("/fast"), 1)
                        break
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            task = asyncio.create_task(
                self.connector(server.sockets[0].getsockname()[1]).run_forever(stop)
            )
            try:
                with self.assertLogs(
                    "guild_connector.tunnel_client", level="WARNING"
                ) as logs:
                    await asyncio.wait_for(finished, 8)
                self.assertTrue(
                    any("reason=websocket_close_1011" in line for line in logs.output)
                )
            finally:
                stop.set()
                await asyncio.wait_for(task, 3)

    async def test_connector_rejects_untrusted_gateway_before_forwarding(self):
        await self.reject_invalid_gateway(trust_server=False)

    async def test_connector_rejects_gateway_redirects_before_sending_credentials(self):
        reached = []

        async def handler(socket):
            reached.append(socket.request.path)

        async with serve(handler, "127.0.0.1", 0, ssl=self.tls) as destination:
            port = destination.sockets[0].getsockname()[1]
            for status in (300, 301, 302, 303, 307, 308):
                for cross_origin in (False, True):
                    with self.subTest(status=status, cross_origin=cross_origin):
                        paths = []

                        def redirect(connection, request):
                            paths.append(request.path)
                            response = connection.respond(
                                HTTPStatus(status), "redirect"
                            )
                            response.headers["Location"] = (
                                f"wss://127.0.0.1:{port}/redirected"
                                if cross_origin
                                else "/redirected"
                            )
                            return response

                        async with serve(
                            handler,
                            "127.0.0.1",
                            0,
                            ssl=self.tls,
                            process_request=redirect,
                        ) as origin:
                            rotated = asyncio.Event()
                            rotated.set()
                            connector = self.connector(
                                origin.sockets[0].getsockname()[1], rotated=rotated
                            )
                            with self.assertRaisesRegex(
                                ProtocolError, "redirects are not allowed"
                            ):
                                await asyncio.wait_for(
                                    connector.run_forever(asyncio.Event()), 3
                                )
                        self.assertEqual(len(paths), 1)
                        self.assertNotEqual(paths[0], "/redirected")
        self.assertEqual(reached, [])
        self.assertEqual(self.requests, [])

    async def test_default_trust_rejects_private_gateway_before_sending_credential(
        self,
    ):
        connected = []

        async def handler(socket):
            connected.append(socket)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            connector = PrivateConnector(
                tunnel=TunnelClient(
                    base_url=f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}",
                    credential=self.credential,
                ),
                destinations={},
            )
            with self.assertRaisesRegex(
                ProtocolError, "certificate verification failed"
            ):
                await asyncio.wait_for(connector.run_forever(asyncio.Event()), 3)
        self.assertEqual(connected, [])
        self.assertEqual(self.requests, [])

    async def test_connector_rejects_wrong_gateway_hostname_before_forwarding(self):
        await self.reject_invalid_gateway(trust_server=True)

    async def reject_invalid_gateway(self, *, trust_server):
        with tempfile.TemporaryDirectory(prefix="guild-untrusted-gateway-") as folder:
            certificate, key = Path(folder) / "server.pem", Path(folder) / "key.pem"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=wrong-gateway.invalid",
                    "-addext",
                    "subjectAltName=DNS:wrong-gateway.invalid",
                    "-keyout",
                    str(key),
                    "-out",
                    str(certificate),
                ],
                check=True,
                capture_output=True,
            )
            self.tls.load_cert_chain(certificate, key)
            connections = []

            async def handler(socket):
                connections.append(socket)
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {
                            "type": "ready",
                            "protocol_version": 5,
                            "max_in_flight": 2,
                        }
                    )
                )
                await socket.send(json.dumps(self.request("/unauthorized")))

            ca_file = str(certificate if trust_server else self.cert)
            async with serve(
                handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
            ) as server:
                connector = self.connector(
                    server.sockets[0].getsockname()[1], ca_file=ca_file
                )
                with self.assertRaisesRegex(
                    ProtocolError, "certificate verification failed"
                ):
                    await asyncio.wait_for(connector.run_forever(asyncio.Event()), 3)
            self.assertEqual(connections, [])
            self.assertEqual(self.requests, [])

    async def test_memory_pressure_rejects_new_call_and_preserves_active_stream(self):
        mib = 1024 * 1024
        snapshot = MemorySnapshot(256 * mib, 256 * mib)
        budget = MemoryBudget(lambda: snapshot)
        stop = asyncio.Event()
        finished = asyncio.get_running_loop().create_future()
        connections = 0
        streamed = self.request("/stream") | {"stream_response": True}
        denied = self.request("/must-not-run") | {"method": "POST"}
        admitted = self.request("/after-pressure") | {"method": "POST"}

        async def handler(socket):
            nonlocal snapshot, connections
            connections += 1
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 64}
                    )
                )
                await socket.send(json.dumps(streamed))
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {"type": "ack", "id": streamed["id"]},
                )
                self.assertEqual(
                    json.loads(await socket.recv())["type"], "response_start"
                )
                first = json.loads(await socket.recv())
                self.assertEqual(
                    b64decode(first["response_body_base64"]), b"data: first\n\n"
                )
                snapshot = MemorySnapshot(256 * mib, 0)
                await socket.send(json.dumps(denied))
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {
                        "type": "error",
                        "id": denied["id"],
                        "error_code": "connector_busy",
                    },
                )
                await socket.send(json.dumps({"type": "ping", "nonce": "still-live"}))
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {"type": "pong", "nonce": "still-live"},
                )
                query_id = str(uuid4())
                await socket.send(json.dumps({"type": "list_targets", "id": query_id}))
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {"type": "targets", "id": query_id, "names": ["local"]},
                )
                self.assertEqual(self.requests, ["/stream"])
                snapshot = MemorySnapshot(256 * mib, 256 * mib)
                await socket.send(json.dumps(admitted))
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {"type": "ack", "id": admitted["id"]},
                )
                self.assertEqual(
                    json.loads(await socket.recv())["response_status"], 201
                )
                self.release_slow.set()
                last = json.loads(await socket.recv())
                self.assertEqual(
                    b64decode(last["response_body_base64"]), b"data: second\n\n"
                )
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {"type": "response_end", "id": streamed["id"]},
                )
                await socket.send(json.dumps({"type": "ping", "nonce": "finished"}))
                self.assertEqual(json.loads(await socket.recv())["type"], "pong")
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            connector = self.connector(
                server.sockets[0].getsockname()[1], memory_budget=budget
            )
            running = asyncio.create_task(connector.run_forever(stop))
            try:
                await asyncio.wait_for(finished, 4)
                self.assertEqual(self.requests, ["/stream", "/after-pressure"])
                self.assertEqual(connections, 1)
            finally:
                self.release_slow.set()
                stop.set()
                await asyncio.wait_for(running, 3)
        self.assertIsNotNone(budget.reserve(128 * mib))

    async def test_cancelled_stream_releases_memory_for_the_next_call(self):
        mib = 1024 * 1024
        budget = MemoryBudget(lambda: MemorySnapshot(256 * mib, 256 * mib))
        # Leave room for one stream and its request, then fill the remaining budget.
        held = budget.reserve(126 * mib)
        stop = asyncio.Event()
        finished = asyncio.get_running_loop().create_future()
        request = self.request("/stream") | {"stream_response": True}
        next_request = self.request("/stream") | {"stream_response": True}

        async def handler(socket):
            try:
                await socket.recv()
                await socket.send(
                    json.dumps(
                        {"type": "ready", "protocol_version": 5, "max_in_flight": 64}
                    )
                )
                await socket.send(json.dumps(request))
                for kind in ("ack", "response_start", "response_chunk"):
                    self.assertEqual(json.loads(await socket.recv())["type"], kind)
                await socket.send(json.dumps({"type": "cancel", "id": request["id"]}))
                await socket.send(json.dumps({"type": "ping", "nonce": "cancelled"}))
                self.assertEqual(json.loads(await socket.recv())["type"], "pong")
                await socket.send(json.dumps(next_request))
                self.assertEqual(
                    json.loads(await socket.recv()),
                    {"type": "ack", "id": next_request["id"]},
                )
                finished.set_result(None)
                await stop.wait()
            except Exception as error:
                if not finished.done():
                    finished.set_exception(error)

        async with serve(
            handler, "127.0.0.1", 0, ssl=self.tls, subprotocols=["guild-tunnel-v5"]
        ) as server:
            connector = self.connector(
                server.sockets[0].getsockname()[1], memory_budget=budget
            )
            running = asyncio.create_task(connector.run_forever(stop))
            try:
                await asyncio.wait_for(finished, 4)
            finally:
                self.release_slow.set()
                stop.set()
                await asyncio.wait_for(running, 3)
        held.release()
        self.assertIsNotNone(budget.reserve(128 * mib))
