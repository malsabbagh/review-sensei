"""Exercise the real urllib/HTTPSConnection stack without network I/O."""

import io
import socket
import ssl
import unittest
from concurrent.futures import Future
from contextlib import ExitStack, contextmanager
from threading import Event, Thread
from unittest.mock import Mock, patch
from urllib.request import Request

from review_sensei import request_packing
from review_sensei.errors import ProviderError
from review_sensei.models import ProviderRequest
from review_sensei.providers import transport as http_transport
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)


class _Socket:
    def __init__(self, response):
        self.response = response
        self.sent = []
        self.timeouts = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def sendall(self, data):
        self.sent.append(bytes(data))

    def makefile(self, mode, *args):
        return io.BytesIO(self.response)

    def close(self):
        pass

    def setsockopt(self, *args):
        pass


class _DelayedResponse(io.RawIOBase):
    def __init__(self, sock, chunks, advance):
        super().__init__()
        self.sock = sock
        self.chunks = chunks
        self.advance = advance
        self.receive_timeouts = []

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if not self.chunks:
            return 0
        delay, chunk = self.chunks[0]
        remaining = self.sock.timeouts[-1]
        self.receive_timeouts.append(remaining)
        if delay > remaining:
            self.advance(remaining)
            raise TimeoutError("synthetic socket timed out")
        self.advance(delay)
        assert len(chunk) <= len(buffer)
        buffer[: len(chunk)] = chunk
        self.chunks.pop(0)
        return len(chunk)


class ProviderHTTPSContractTests(unittest.TestCase):
    @contextmanager
    def transport(self, *, proxy=False, redirect=False, certificate_error=False):
        with ExitStack() as stack:
            yield self._transport(
                stack,
                proxy=proxy,
                redirect=redirect,
                certificate_error=certificate_error,
            )

    def _transport(self, stack, *, proxy, redirect, certificate_error):
        body = b'{"choices":[{"message":{"content":"ok"}}]}'
        response = (
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/v1\r\nContent-Length: 0\r\n\r\n"
            if redirect
            else b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        sock = _Socket(response)
        # CONNECT consumes its own response before TLS starts.
        if proxy:
            original_makefile = sock.makefile
            responses = [io.BytesIO(b"HTTP/1.1 200 Connection established\r\n\r\n")]

            def makefile(*args):
                return responses.pop() if responses else original_makefile(*args)

            stack.enter_context(patch.object(sock, "makefile", side_effect=makefile))
        stack.enter_context(
            patch(
                "urllib.request.getproxies",
                return_value={"https": "http://proxy:password@proxy.test:8080"}
                if proxy
                else {},
            )
        )
        stack.enter_context(patch("urllib.request.proxy_bypass", return_value=False))
        # Capture the same target for the standard and deadline-aware paths.
        # Neither path may consult system DNS or open a network connection.
        connect = Mock(return_value=sock)
        stack.enter_context(patch("socket.create_connection", connect))
        stack.enter_context(
            patch(
                "review_sensei.providers.transport._connect_before",
                side_effect=lambda deadline, *args: connect(*args),
            )
        )
        stack.enter_context(
            patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS"))
        )
        wrap = stack.enter_context(
            patch.object(
                ssl.SSLContext,
                "wrap_socket",
                side_effect=ssl.SSLCertVerificationError("synthetic rejection")
                if certificate_error
                else None,
                return_value=sock,
            )
        )
        return sock, connect, wrap

    def providers(self, base_url):
        if "openrouter.ai" in base_url:
            return OpenRouterProvider(
                base_url=base_url,
                model="test/model",
                api_key="synthetic-key",
                routing_policy=OpenRouterRoutingPolicy("openai"),
            )
        return OpenAICompatibleProvider(
            model="gpt-4o-mini",
            base_url=base_url,
            api_key="synthetic-key",
            allow_custom_endpoint="api.openai.com" not in base_url,
        )

    def test_default_handlers_parse_default_and_custom_ports(self):
        for url, host, port in (
            ("https://api.openai.com/v1", "api.openai.com", 443),
            ("https://api.openai.com:443/v1", "api.openai.com", 443),
            ("https://custom.example:8443/v1", "custom.example", 8443),
            ("https://custom.example:0/v1", "custom.example", 0),
            ("https://[::1]:8443/v1", "::1", 8443),
            ("https://openrouter.ai/api/v1", "openrouter.ai", 443),
            ("https://openrouter.ai:443/api/v1", "openrouter.ai", 443),
        ):
            with self.subTest(url=url):
                with self.transport() as transport:
                    sock, connect, wrap = transport
                    provider = self.providers(url)
                    self.assertEqual(
                        provider.complete(ProviderRequest(prompt="synthetic")).text,
                        "ok",
                    )
                    self.assertEqual(connect.call_args.args[0], (host, port))
                    self.assertTrue(sock.timeouts)
                    self.assertTrue(all(timeout > 0 for timeout in sock.timeouts))
                    self.assertEqual(wrap.call_args.kwargs["server_hostname"], host)
                    self.assertTrue(provider._ssl_context.check_hostname)
                    self.assertEqual(
                        provider._ssl_context.verify_mode, ssl.CERT_REQUIRED
                    )

    def test_finite_deadline_reaches_the_bounded_https_connector(self) -> None:
        connect_before = http_transport._connect_before
        for base_url, hostname in (
            ("https://api.openai.com/v1", "api.openai.com"),
            ("https://openrouter.ai/api/v1", "openrouter.ai"),
        ):
            for proxy, expected_phases in (
                (False, [("TCP connect", 5.0), ("TLS handshake", 4.0), ("POST", 3.0)]),
                (
                    True,
                    [
                        ("TCP connect", 5.0),
                        ("proxy CONNECT", 4.0),
                        ("TLS handshake", 3.0),
                        ("POST", 2.0),
                    ],
                ),
            ):
                now = 250.0
                phases = []
                with (
                    self.subTest(base_url=base_url, proxy=proxy),
                    self.transport(proxy=proxy) as (tcp_sock, _, wrap_socket),
                    ExitStack() as after_wrap,
                    patch.object(request_packing, "monotonic", lambda: now),
                    patch.object(http_transport, "monotonic", lambda: now),
                    patch(
                        "socket.create_connection",
                        side_effect=AssertionError("unexpected ordinary connector"),
                    ) as ordinary_connect,
                ):
                    provider = self.providers(base_url)
                    open_request = provider._safe_opener.open
                    tls_sock = _Socket(tcp_sock.response)

                    def advance(seconds: float) -> None:
                        nonlocal now
                        now += seconds

                    def enter_urllib(request: Request, *, timeout: float):
                        advance(1.0)
                        return open_request(request, timeout=timeout)

                    def resolve(_host: str, port: int, *_args: object):
                        advance(1.0)
                        return [
                            (
                                socket.AF_INET,
                                socket.SOCK_STREAM,
                                6,
                                "",
                                ("192.0.2.1", port),
                            )
                        ]

                    def record_phase(
                        phase: str, sock: _Socket, *, seconds: float = 1.0
                    ) -> None:
                        phases.append(
                            (phase, sock.timeouts[-1] if sock.timeouts else None)
                        )
                        advance(seconds)

                    def dial(_address: tuple[str, int]) -> None:
                        record_phase("TCP connect", tcp_sock)

                    send_tcp = tcp_sock.sendall
                    send_tls = tls_sock.sendall

                    def send_connect(data: bytes) -> None:
                        self.assertTrue(data.startswith(b"CONNECT "))
                        record_phase("proxy CONNECT", tcp_sock)
                        send_tcp(data)

                    def send_post(data: bytes) -> None:
                        send_tls(data)
                        if data.startswith(b"POST "):
                            record_phase("POST", tls_sock, seconds=0.0)
                        else:
                            advance(0.5)

                    def handshake(unwrapped: _Socket, **_kwargs: object) -> _Socket:
                        self.assertIs(unwrapped, tcp_sock)
                        record_phase("TLS handshake", tcp_sock)

                        def reject_tcp(*_args, **_kwargs):
                            self.fail("TCP socket used after TLS wrapping")

                        after_wrap.enter_context(
                            patch.multiple(
                                tcp_sock,
                                settimeout=reject_tcp,
                                sendall=reject_tcp,
                                makefile=reject_tcp,
                                connect=reject_tcp,
                                setsockopt=reject_tcp,
                                close=reject_tcp,
                            )
                        )
                        return tls_sock

                    wrap_socket.side_effect = handshake
                    delayed = _DelayedResponse(
                        tls_sock, [(0, tls_sock.response)], advance
                    )
                    with (
                        io.BufferedReader(delayed) as stream,
                        patch.object(
                            provider._safe_opener, "open", side_effect=enter_urllib
                        ),
                        patch.object(
                            http_transport,
                            "_connect_before",
                            wraps=connect_before,
                        ) as bounded_connect,
                        patch("socket.getaddrinfo", side_effect=resolve),
                        patch("socket.socket", return_value=tcp_sock),
                        patch.object(
                            tcp_sock, "connect", side_effect=dial, create=True
                        ),
                        patch.object(tcp_sock, "sendall", side_effect=send_connect),
                        patch.object(tls_sock, "sendall", side_effect=send_post),
                        patch.object(tls_sock, "makefile", return_value=stream),
                    ):
                        response = provider.complete(
                            ProviderRequest(prompt="synthetic", timeout_seconds=7)
                        )
                    self.assertEqual(response.text, "ok")
                    address = ("proxy.test", 8080) if proxy else (hostname, 443)
                    bounded_connect.assert_called_once_with(257.0, address, 7.0, None)
                    ordinary_connect.assert_not_called()
                    self.assertEqual(phases, expected_phases)
                    self.assertEqual(len(tcp_sock.sent), int(proxy))
                    self.assertEqual(delayed.receive_timeouts, [1.5 if proxy else 2.5])

    def test_slow_connect_response_chunks_expire_before_tls_or_post(self) -> None:
        for url in ("https://api.openai.com/v1", "https://openrouter.ai/api/v1"):
            now = 250.0
            chunks = [
                (1, b"HTTP/1.1 200 "),
                (2, b"Connection established\r\n"),
                (2, b"\r\n"),
            ]

            def advance(seconds):
                nonlocal now
                now += seconds

            def clock():
                return now

            with (
                self.subTest(url=url),
                self.transport(proxy=True) as (sock, connect, wrap_socket),
                patch.object(request_packing, "monotonic", clock),
                patch.object(http_transport, "monotonic", clock),
            ):
                send_all = sock.sendall

                def send(data):
                    send_all(data)
                    if data.startswith(b"CONNECT "):
                        advance(1.0)

                delayed = _DelayedResponse(sock, chunks, advance)
                with (
                    io.BufferedReader(delayed) as stream,
                    patch.object(sock, "makefile", return_value=stream),
                    patch.object(sock, "sendall", side_effect=send),
                ):
                    provider = self.providers(url)
                    with self.assertRaisesRegex(
                        ProviderError, "request timed out"
                    ) as failure:
                        provider.complete(
                            ProviderRequest(prompt="synthetic", timeout_seconds=5)
                        )
                    self.assertTrue(failure.exception.transient)
                    self.assertTrue(stream.closed)
                self.assertEqual(delayed.receive_timeouts, [4.0, 3.0, 1.0])
                self.assertEqual(now, 255.0)
                self.assertEqual(chunks, [(2, b"\r\n")])
                connect.assert_called_once()
                wrap_socket.assert_not_called()
                (frame,) = sock.sent
                self.assertTrue(frame.startswith(b"CONNECT "))

    def test_post_headers_at_deadline_prevent_body_write(self) -> None:
        for url in ("https://api.openai.com/v1", "https://openrouter.ai/api/v1"):
            for proxy in (False, True):
                now = 250.0
                with (
                    self.subTest(url=url, proxy=proxy),
                    self.transport(proxy=proxy) as (sock, _, _),
                    patch.object(request_packing, "monotonic", lambda: now),
                    patch.object(http_transport, "monotonic", lambda: now),
                ):
                    provider = self.providers(url)
                    send_all = sock.sendall

                    def expire_on_headers(data: bytes) -> None:
                        nonlocal now
                        send_all(data)
                        if data.startswith(b"POST "):
                            now = 257.0

                    with (
                        patch.object(sock, "sendall", side_effect=expire_on_headers),
                        self.assertRaises(ProviderError),
                    ):
                        provider.complete(
                            ProviderRequest(prompt="synthetic", timeout_seconds=7)
                        )
                    self.assertEqual(len(sock.sent), 2 if proxy else 1)
                    self.assertTrue(sock.sent[-1].startswith(b"POST "))
                    _, separator, body = sock.sent[-1].partition(b"\r\n\r\n")
                    self.assertEqual(separator, b"\r\n\r\n")
                    self.assertEqual(body, b"")

    def test_stalled_upload_uses_budget_left_after_post_headers(self) -> None:
        for url in ("https://api.openai.com/v1", "https://openrouter.ai/api/v1"):
            now = 250.0
            with (
                self.subTest(url=url),
                self.transport() as (tcp_sock, _, wrap_socket),
                patch.object(request_packing, "monotonic", lambda: now),
                patch.object(http_transport, "monotonic", lambda: now),
            ):
                tls_sock = _Socket(tcp_sock.response)
                wrap_socket.return_value = tls_sock
                provider = self.providers(url)
                request = ProviderRequest(prompt="synthetic", timeout_seconds=7)
                request_body = provider.encode_request(request).body
                send_all = tls_sock.sendall
                write_timeouts = []

                def send(data: bytes) -> None:
                    nonlocal now
                    timeout = tls_sock.timeouts[-1]
                    write_timeouts.append(timeout)
                    if data.startswith(b"POST "):
                        send_all(data)
                        now += 5.0
                        return
                    self.assertEqual(data, request_body)
                    body_write_seconds = 3.0
                    now += min(timeout, body_write_seconds)
                    if timeout < body_write_seconds:
                        raise TimeoutError("synthetic body write timed out")
                    send_all(data)

                with (
                    patch.object(tls_sock, "sendall", side_effect=send),
                    patch.object(tls_sock, "makefile") as read_response,
                    patch.object(tls_sock, "close", wraps=tls_sock.close) as close,
                    self.assertRaisesRegex(
                        ProviderError, "request timed out"
                    ) as failure,
                ):
                    provider.complete(request)

                self.assertTrue(failure.exception.transient)
                self.assertEqual(write_timeouts, [7.0, 2.0])
                self.assertEqual(now, 257.0)
                self.assertEqual(tcp_sock.sent, [])
                read_response.assert_not_called()
                close.assert_called_once()

    def test_successful_upload_reduces_response_read_budget(self) -> None:
        body = b'{"choices":[{"message":{"content":"ok"}}]}'
        response = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
        for url in ("https://api.openai.com/v1", "https://openrouter.ai/api/v1"):
            for timeout in (7, 9):
                now = 250.0
                chunks = [(6, response)]

                def advance(seconds):
                    nonlocal now
                    now += seconds

                with (
                    self.subTest(url=url, timeout=timeout),
                    self.transport() as (sock, _, _),
                    patch.object(request_packing, "monotonic", lambda: now),
                    patch.object(http_transport, "monotonic", lambda: now),
                ):
                    provider = self.providers(url)
                    request = ProviderRequest(
                        prompt="synthetic", timeout_seconds=timeout
                    )
                    request_body = provider.encode_request(request).body
                    send_all = sock.sendall

                    def send(data):
                        send_all(data)
                        if data == request_body:
                            advance(2)

                    delayed = _DelayedResponse(sock, chunks, advance)
                    with (
                        io.BufferedReader(delayed) as stream,
                        patch.object(sock, "makefile", return_value=stream),
                        patch.object(sock, "sendall", side_effect=send),
                    ):
                        # The six-second response fits seven fresh seconds, but
                        # the completed upload has already consumed two seconds.
                        if timeout == 7:
                            with self.assertRaisesRegex(
                                ProviderError, "request timed out"
                            ) as failure:
                                provider.complete(request)
                            self.assertTrue(failure.exception.transient)
                            self.assertEqual(now, 257.0)
                            self.assertEqual(chunks, [(6, response)])
                        else:
                            self.assertEqual(provider.complete(request).text, "ok")
                            self.assertEqual(now, 258.0)
                            self.assertEqual(chunks, [])

                    headers, uploaded = sock.sent
                    self.assertTrue(headers.startswith(b"POST "))
                    self.assertEqual(uploaded, request_body)
                    self.assertEqual(delayed.receive_timeouts, [timeout - 2])
                    self.assertTrue(stream.closed)

    def test_slow_body_chunks_share_one_request_deadline(self) -> None:
        body = b'{"choices":[{"message":{"content":"ok"}}]}'
        head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)
        for url in ("https://api.openai.com/v1", "https://openrouter.ai/api/v1"):
            for timeout, tls_seconds, header_seconds in (
                (5, 0, 0),
                (7, 0, 0),
                (7, 2, 0),
                (7, 0, 2),
            ):
                now = 250.0
                # The six-second body fits a fresh seven-second timeout, but
                # exceeds the original deadline after two seconds of TLS or headers.
                chunks = [
                    (header_seconds, head),
                    (2, body[:4]),
                    (2, body[4:8]),
                    (2, body[8:]),
                ]

                def advance(seconds):
                    nonlocal now
                    now += seconds

                with (
                    self.subTest(
                        url=url,
                        timeout=timeout,
                        tls_seconds=tls_seconds,
                        header_seconds=header_seconds,
                    ),
                    self.transport() as (sock, _, wrap_socket),
                    patch.object(request_packing, "monotonic", lambda: now),
                    patch.object(http_transport, "monotonic", lambda: now),
                ):

                    def handshake(*_args: object, **_kwargs: object) -> _Socket:
                        nonlocal now
                        now += tls_seconds
                        return sock

                    wrap_socket.side_effect = handshake

                    delayed = _DelayedResponse(sock, chunks, advance)
                    with (
                        io.BufferedReader(delayed) as stream,
                        patch.object(sock, "makefile", return_value=stream),
                    ):
                        provider = self.providers(url)
                        request = ProviderRequest(
                            prompt="synthetic", timeout_seconds=timeout
                        )
                        header_timeout = timeout - tls_seconds
                        if header_timeout - header_seconds == 5:
                            with self.assertRaisesRegex(
                                ProviderError, "request timed out"
                            ) as failure:
                                provider.complete(request)
                            self.assertTrue(failure.exception.transient)
                            self.assertEqual(
                                delayed.receive_timeouts, [header_timeout, 5, 3, 1]
                            )
                            self.assertEqual(now, 250.0 + timeout)
                            self.assertEqual(chunks, [(2, body[8:])])
                        else:
                            self.assertEqual(provider.complete(request).text, "ok")
                            self.assertEqual(delayed.receive_timeouts, [7, 7, 5, 3])
                            self.assertEqual(now, 256.0)
                            self.assertEqual(chunks, [])
                        self.assertTrue(stream.closed)

    def test_dns_at_deadline_stops_before_tcp_connect(self) -> None:
        connect_before = http_transport._connect_before
        for url, hostname in (
            ("https://api.openai.com/v1", "api.openai.com"),
            ("https://openrouter.ai/api/v1", "openrouter.ai"),
        ):
            now = 250.0

            def resolve_at_deadline(deadline: float, address: tuple[str, int]):
                nonlocal now
                now = deadline
                return [
                    (
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        6,
                        "",
                        ("192.0.2.1", address[1]),
                    )
                ]

            with (
                self.subTest(url=url),
                self.transport() as (sock, ordinary_connect, wrap_socket),
                patch.object(request_packing, "monotonic", lambda: now),
                patch.object(http_transport, "monotonic", lambda: now),
                patch.object(http_transport, "_connect_before", connect_before),
                patch.object(
                    http_transport, "_resolve_before", side_effect=resolve_at_deadline
                ) as resolve,
                patch(
                    "socket.socket", side_effect=AssertionError("unexpected TCP socket")
                ) as tcp_socket,
            ):
                provider = self.providers(url)
                with self.assertRaises(ProviderError):
                    provider.complete(
                        ProviderRequest(prompt="synthetic", timeout_seconds=7)
                    )
                resolve.assert_called_once_with(257.0, (hostname, 443))
                ordinary_connect.assert_not_called()
                tcp_socket.assert_not_called()
                wrap_socket.assert_not_called()
                self.assertEqual(sock.sent, [])

    def test_blocked_dns_expires_before_the_resolver_returns(self) -> None:
        connect_before = http_transport._connect_before
        for url, hostname in (
            ("https://api.openai.com/v1", "api.openai.com"),
            ("https://openrouter.ai/api/v1", "openrouter.ai"),
        ):
            entered, release = Event(), Event()
            workers: list[Thread] = []
            result = Future()

            def resolve(_host, port, *_args):
                entered.set()
                if not release.wait(5):
                    raise AssertionError(
                        "the request did not finish while DNS was blocked"
                    )
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", port))
                ]

            def track_thread(*args, **kwargs):
                worker = Thread(*args, **kwargs)
                workers.append(worker)
                return worker

            wait = result.result

            def wait_for_result(*, timeout):
                with self.assertRaises(TimeoutError) as expired:
                    wait(timeout=timeout)
                raise expired.exception

            # Freeze deadline arithmetic and exercise the real timed wait.
            # The release event is opened only after the caller has returned.
            with (
                self.subTest(url=url),
                self.transport() as (sock, ordinary_connect, wrap_socket),
                patch.object(request_packing, "monotonic", return_value=250.0),
                patch.object(http_transport, "monotonic", return_value=250.0),
                patch.object(http_transport, "_connect_before", connect_before),
                patch.object(http_transport, "Thread", side_effect=track_thread),
                patch.object(http_transport, "Future", return_value=result),
                patch.object(
                    result, "result", side_effect=wait_for_result
                ) as wait_for_dns,
                patch("socket.getaddrinfo", side_effect=resolve) as lookup,
                patch(
                    "socket.socket", side_effect=AssertionError("unexpected TCP socket")
                ) as tcp_socket,
            ):
                provider = self.providers(url)
                try:
                    with self.assertRaises(ProviderError) as error:
                        provider.complete(
                            ProviderRequest(prompt="synthetic", timeout_seconds=0.25)
                        )
                    self.assertTrue(error.exception.transient)
                    self.assertTrue(
                        entered.wait(3), "the resolver never entered getaddrinfo"
                    )
                    lookup.assert_called_once_with(hostname, 443, 0, socket.SOCK_STREAM)
                    wait_for_dns.assert_called_once_with(timeout=0.25)
                    self.assertEqual(len(workers), 1)
                    self.assertTrue(workers[0].daemon)
                    self.assertTrue(workers[0].is_alive())
                    self.assertFalse(result.done())
                finally:
                    release.set()
                    for worker in workers:
                        if worker.ident is not None:
                            worker.join(3)
                            self.assertFalse(worker.is_alive())

                ordinary_connect.assert_not_called()
                tcp_socket.assert_not_called()
                wrap_socket.assert_not_called()
                self.assertEqual(sock.sent, [])

    def test_handshake_at_deadline_stops_before_post(self) -> None:
        for url in ("https://api.openai.com/v1", "https://openrouter.ai/api/v1"):
            now = 250.0
            with (
                self.subTest(url=url),
                self.transport() as (sock, _, wrap_socket),
                patch.object(request_packing, "monotonic", lambda: now),
                patch.object(http_transport, "monotonic", lambda: now),
            ):
                provider = self.providers(url)

                def expire_at_handshake(*_args: object, **_kwargs: object) -> _Socket:
                    nonlocal now
                    now += 7.0
                    return sock

                wrap_socket.side_effect = expire_at_handshake
                with self.assertRaises(ProviderError):
                    provider.complete(
                        ProviderRequest(prompt="synthetic", timeout_seconds=7)
                    )
                wrap_socket.assert_called_once()
                self.assertEqual(sock.sent, [])

    def test_https_without_a_request_deadline_uses_the_ordinary_connector(self) -> None:
        base_url = "https://api.openai.com/v1"
        for proxy in (False, True):
            with (
                self.subTest(proxy=proxy),
                self.transport(proxy=proxy) as (sock, _, _),
                patch(
                    "socket.create_connection", return_value=sock
                ) as ordinary_connect,
                patch.object(
                    http_transport,
                    "_connect_before",
                    side_effect=AssertionError("unexpected bounded connector"),
                ) as bounded_connect,
            ):
                provider = self.providers(base_url)
                with provider._safe_opener.open(
                    Request(base_url), timeout=7
                ) as response:
                    self.assertEqual(response.status, 200)
                address = ("proxy.test", 8080) if proxy else ("api.openai.com", 443)
                ordinary_connect.assert_called_once_with(address, 7, None)
                bounded_connect.assert_not_called()

    def test_proxy_connect_verifies_origin_and_separates_credentials(self):
        for url in (
            "https://api.openai.com:443/v1",
            "https://custom.example:8443/v1",
            "https://openrouter.ai:443/api/v1",
        ):
            with self.subTest(url=url), self.transport(proxy=True) as transport:
                sock, connect, wrap = transport
                provider = self.providers(url)
                self.assertEqual(
                    provider.complete(ProviderRequest(prompt="synthetic")).text, "ok"
                )
                self.assertEqual(connect.call_args.args[0], ("proxy.test", 8080))
                host = (
                    "custom.example"
                    if "custom.example" in url
                    else "openrouter.ai"
                    if "openrouter.ai" in url
                    else "api.openai.com"
                )
                self.assertEqual(wrap.call_args.kwargs["server_hostname"], host)
                tunnel, origin = b"".join(sock.sent).split(b"\r\n\r\n", 1)
                self.assertIn(
                    f"CONNECT {host}:{8443 if host == 'custom.example' else 443}".encode(),
                    tunnel,
                )
                self.assertNotIn(b"synthetic-key", tunnel)
                self.assertIn(b"Proxy-Authorization:", tunnel)
                self.assertNotIn(b"Proxy-Authorization:", origin)
                self.assertIn(b"Bearer synthetic-key", origin)

    def test_certificate_failure_has_no_insecure_retry(self):
        _, connect, wrap = self.enterContext(self.transport(certificate_error=True))
        provider = self.providers("https://api.openai.com/v1")
        with self.assertRaises(ProviderError):
            provider.complete(ProviderRequest(prompt="synthetic"))
        self.assertEqual(connect.call_count, 1)
        self.assertEqual(wrap.call_count, 1)

    def test_redirect_refused_without_second_connection(self):
        for url in ("https://api.openai.com/v1", "https://openrouter.ai/api/v1"):
            with self.subTest(url=url), self.transport(redirect=True) as transport:
                _, connect, _ = transport
                provider = self.providers(url)
                with self.assertRaisesRegex(ProviderError, "redirected"):
                    provider.complete(ProviderRequest(prompt="synthetic"))
                self.assertEqual(connect.call_count, 1)

    def test_destination_mutation_refused_before_connection(self):
        _, connect, _ = self.enterContext(self.transport())
        provider = self.providers("https://openrouter.ai/api/v1")
        for url in (
            "https://evil.example/api/v1",
            "https://openrouter.ai:8443/api/v1",
            "http://openrouter.ai/api/v1",
            "https://user@openrouter.ai/api/v1",
            "https://openrouter.ai/api/v1?q=x",
            "https://openrouter.ai/api/v1#fragment",
        ):
            with self.subTest(url=url), self.assertRaises(ProviderError):
                next(
                    handler
                    for handler in provider._safe_opener.handlers
                    if hasattr(handler, "https_open")
                ).https_open(Request(url))
        request = Request("https://openrouter.ai/api/v1")
        request.host = "evil.example:443"
        with self.assertRaises(ProviderError):
            provider._safe_opener.open(request, timeout=1)
        self.assertEqual(connect.call_count, 0)

    def test_openrouter_disallowed_port_rejected(self):
        with self.assertRaises(ValueError):
            self.providers("https://openrouter.ai:8443/api/v1")

    def test_explicit_zero_port_cannot_inherit_default_port_authority(self):
        _, connect, _ = self.enterContext(self.transport())
        provider = self.providers("https://custom.example:0/v1")
        with self.assertRaisesRegex(ProviderError, "TLS host mismatch"):
            provider._safe_opener.open(
                Request("https://custom.example:443/v1"), timeout=1
            )
        self.assertEqual(connect.call_count, 0)

    def test_tampered_connect_destination_refused_before_connection(self):
        _, connect, _ = self.enterContext(self.transport())
        provider = self.providers("https://api.openai.com/v1")
        request = Request("https://api.openai.com/v1")
        request.set_proxy("proxy.test:8080", "http")
        with (
            patch.object(request, "_tunnel_host", "evil.example:443", create=True),
            self.assertRaisesRegex(ProviderError, "TLS host mismatch"),
        ):
            provider._safe_opener.open(request, timeout=1)
        self.assertEqual(connect.call_count, 0)
