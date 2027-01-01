import gc
import io
import socket
import ssl
import sys
import threading
import unittest
from contextlib import contextmanager
from unittest.mock import patch
from urllib.error import URLError
from urllib.request import Request

from review_sensei.errors import ProviderError
from review_sensei.providers.transport import (
    CancellationSafeHTTPHandler,
    CancellationSafeHTTPSHandler,
    DestinationBoundHTTPSHandler,
    read_bounded_body,
    response_read_deadline,
)


class _ChunkedResponse:
    def __init__(self, chunks: list[bytes]):
        self.chunks = list(chunks)

    def read(self, size: int):
        if not self.chunks:
            return b""
        chunk = self.chunks.pop(0)
        return chunk[:size]


class _IgnoringSizeResponse:
    def __init__(self, body: bytes):
        self.body = body
        self.done = False

    def read(self, size: int):
        if self.done:
            return b""
        self.done = True
        return self.body


class ReadBoundedBodyTests(unittest.TestCase):
    def test_accepts_exact_maximum(self):
        body = read_bounded_body(_ChunkedResponse([b"abcde"]), 5, label="response")
        self.assertEqual(bytes(body), b"abcde")

    def test_rejects_one_byte_over_maximum_in_a_single_chunk(self):
        with self.assertRaisesRegex(ProviderError, "exceeded the configured size"):
            read_bounded_body(_ChunkedResponse([b"abcdef"]), 5, label="response")

    def test_rejects_one_byte_over_maximum_after_exact_fill(self):
        with self.assertRaisesRegex(ProviderError, "exceeded the configured size"):
            read_bounded_body(_ChunkedResponse([b"abcd", b"ef"]), 5, label="response")

    def test_rejects_two_byte_probe_when_one_byte_remains(self):
        with self.assertRaisesRegex(ProviderError, "exceeded the configured size"):
            read_bounded_body(
                _IgnoringSizeResponse(b"xy"),
                1,
                label="response",
            )

    def test_rejects_response_that_ignores_requested_size(self):
        with self.assertRaisesRegex(ProviderError, "exceeded the configured size"):
            read_bounded_body(_IgnoringSizeResponse(b"x" * 8), 4, label="response")


class ResponseConstructionTests(unittest.TestCase):
    def handlers(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        return (
            (CancellationSafeHTTPHandler(), "http"),
            (CancellationSafeHTTPSHandler(context), "https"),
            (
                DestinationBoundHTTPSHandler(
                    context,
                    expected_hostname="synthetic.test",
                    expected_port=443,
                    label="Synthetic",
                ),
                "https",
            ),
        )

    @contextmanager
    def transport(self, *, error=None, body=None):
        class Socket:
            def __init__(self):
                self.file = body or io.BytesIO(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n"
                    b"Connection: close\r\n\r\nabc"
                )
                self.closed = False

            def sendall(self, data):
                pass

            def setsockopt(self, *args):
                pass

            def makefile(self, *args):
                if error is not None:
                    raise error
                return self.file

            def close(self):
                self.closed = True

        sock = Socket()
        sock.connect = lambda address: None
        with (
            patch("socket.create_connection", return_value=sock),
            patch(
                "socket.getaddrinfo",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))
                ],
            ),
            patch("socket.socket", return_value=sock),
            patch.object(ssl.SSLContext, "wrap_socket", return_value=sock),
        ):
            yield sock

    def open(self, handler, scheme):
        request = Request(f"{scheme}://synthetic.test/", data=b"synthetic")
        request.timeout = 1
        return getattr(handler, f"{scheme}_open")(request)

    def test_constructor_failures_propagate_without_finalizer_errors(self):
        for handler, scheme in self.handlers():
            for error in (KeyboardInterrupt(), SystemExit(130), OSError("synthetic")):
                unraisable = []
                with (
                    self.subTest(handler=type(handler).__name__, error=type(error)),
                    patch.object(sys, "unraisablehook", unraisable.append),
                    self.transport(error=error) as sock,
                ):
                    with self.assertRaises(type(error)) as caught:
                        self.open(handler, scheme)
                    self.assertIs(caught.exception, error)
                    # Release the interrupted constructor's traceback while the
                    # hook can still observe any IOBase finalization failure.
                    error.__traceback__ = None
                    gc.collect()
                    self.assertEqual(unraisable, [])
                    self.assertTrue(sock.closed)

    def test_initialized_responses_keep_body_and_close_behavior(self):
        for handler, scheme in self.handlers():
            with self.subTest(handler=type(handler).__name__), self.transport() as sock:
                with self.open(handler, scheme) as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), b"abc")
                self.assertTrue(response.closed)
                self.assertTrue(sock.file.closed)
                self.assertTrue(sock.closed)

    def test_initialized_response_read_errors_are_not_masked(self):
        class BrokenBody(io.BytesIO):
            def read(self, size=-1):
                raise OSError("synthetic body failure")

        for handler, scheme in self.handlers():
            body = BrokenBody(
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
            )
            with (
                self.subTest(handler=type(handler).__name__),
                self.transport(body=body),
                self.open(handler, scheme) as response,
                self.assertRaisesRegex(OSError, "synthetic body failure"),
            ):
                response.read()
            self.assertTrue(body.closed)

    def test_deadline_bounds_connect_tls_and_upload_before_reading_headers(self):
        handler, scheme = self.handlers()[-1]
        for exhausted in ("tcp", "tls", "headers", "body"):
            now, phases, timeouts = [0.0], [], []

            def spend(phase):
                phases.append((phase, timeouts[-1] if timeouts else None))
                now[0] += 1 if phase == exhausted else 0.125
                return sock

            with (
                self.subTest(exhausted=exhausted),
                self.transport() as sock,
                patch("review_sensei.providers.transport.monotonic", lambda: now[0]),
                patch.object(
                    ssl.SSLContext, "wrap_socket", lambda *a, **kw: spend("tls")
                ),
                patch.object(
                    sock, "makefile", side_effect=AssertionError("unexpected read")
                ),
            ):
                sock.connect = lambda address: spend("tcp")
                sock.sendall = lambda data: spend(
                    "body" if data == b"synthetic" else "headers"
                )
                sock.settimeout = timeouts.append
                with self.assertRaises(URLError) as failure, response_read_deadline(1):
                    now[0] += 0.125
                    self.open(handler, scheme)
                self.assertIsInstance(failure.exception.reason, TimeoutError)
                self.assertTrue(sock.closed)
                order = ["tcp", "tls", "headers", "body"]
                self.assertEqual(
                    phases,
                    [
                        (name, 1 - (i + 1) * 0.125)
                        for i, name in enumerate(order[: order.index(exhausted) + 1])
                    ],
                )

    def test_plain_http_upload_does_not_reset_the_connect_budget(self):
        handler, scheme = self.handlers()[0]
        now = 0.0
        timeouts, phases = [], []

        def spend(phase):
            nonlocal now
            time_left = timeouts[-1]
            phases.append((phase, time_left))
            if time_left < 0.6:
                now += time_left
                raise TimeoutError("synthetic socket timed out")
            now += 0.6

        with (
            self.transport() as sock,
            patch("review_sensei.providers.transport.monotonic", lambda: now),
        ):

            def connect(address, timeout, _source):
                sock.settimeout(timeout)
                sock.connect(address)
                return sock

            sock.settimeout = timeouts.append
            sock.connect = lambda _address: spend("connect")
            sock.sendall = lambda data: spend(
                "body" if data == b"synthetic" else "headers"
            )
            with (
                patch("socket.create_connection", side_effect=connect),
                patch.object(sock, "makefile", wraps=sock.makefile) as read,
                self.assertRaises(URLError) as failure,
                response_read_deadline(1),
            ):
                self.open(handler, scheme)
            self.assertIsInstance(failure.exception.reason, TimeoutError)
            self.assertEqual(now, 1.0)
            self.assertEqual(phases, [("connect", 1.0), ("headers", 0.4)])
            read.assert_not_called()
            self.assertTrue(sock.closed)

    def test_blocked_lookup_cannot_outlive_the_callers_wait_or_connect_late(self):
        handler, _ = self.handlers()[-1]
        slots = threading.BoundedSemaphore(1)
        release = threading.Event()
        finished = threading.Event()
        workers = []

        def blocked(*args):
            workers.append(threading.current_thread())
            release.wait(3)
            finished.set()
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))]

        with (
            patch("review_sensei.providers.transport._DNS_SLOTS", slots),
            patch("socket.getaddrinfo", side_effect=blocked),
            patch("socket.socket") as connect,
        ):
            try:
                with self.assertRaises(URLError) as error, response_read_deadline(0.25):
                    self.open(handler, "https")
                self.assertIsInstance(error.exception.reason, TimeoutError)
                self.assertEqual(len(workers), 1)
                self.assertFalse(finished.is_set())
                # Timing out the first caller must not abandon its slot and
                # allow an unbounded number of background lookups.
                with (
                    self.assertRaises(URLError) as saturated,
                    response_read_deadline(0.05),
                ):
                    self.open(handler, "https")
                self.assertIsInstance(saturated.exception.reason, TimeoutError)
                self.assertEqual(len(workers), 1)
            finally:
                release.set()
                for worker in workers:
                    if worker is not threading.current_thread():
                        worker.join(3)
                        self.assertFalse(worker.is_alive())
            self.assertTrue(finished.is_set())
            connect.assert_not_called()
            self.assertTrue(slots.acquire(blocking=False))
            slots.release()

    def test_interrupted_resolver_start_never_leaks_or_duplicates_capacity(self):
        handler, _ = self.handlers()[-1]
        launch = threading.Thread.start
        for launched in (False, True):
            slots = threading.BoundedSemaphore(1)
            entered, release = threading.Event(), threading.Event()
            workers, unexpected = [], []

            def resolve(*args):
                entered.set()
                release.wait(3)
                return []

            def interrupt(worker, launched=launched):
                if launched:
                    launch(worker)
                    workers.append(worker)
                    self.assertTrue(entered.wait(2))
                raise KeyboardInterrupt

            with (
                self.subTest(launched=launched),
                patch("review_sensei.providers.transport._DNS_SLOTS", slots),
                patch("socket.getaddrinfo", side_effect=resolve),
                patch("socket.socket") as connect,
                patch.object(threading.Thread, "start", interrupt),
                patch.object(threading, "excepthook", unexpected.append),
            ):
                try:
                    with (
                        self.assertRaises(KeyboardInterrupt),
                        response_read_deadline(2),
                    ):
                        self.open(handler, "https")
                    if launched:
                        self.assertFalse(slots.acquire(blocking=False))
                finally:
                    release.set()
                    for worker in workers:
                        worker.join(3)
                        self.assertFalse(worker.is_alive())
                self.assertEqual(unexpected, [])
                self.assertTrue(slots.acquire(blocking=False))
                self.assertFalse(slots.acquire(blocking=False))
                slots.release()
                connect.assert_not_called()

    def test_failed_resolver_launch_releases_capacity_without_a_connection(self):
        slots = threading.BoundedSemaphore(1)
        handler, _ = self.handlers()[-1]
        with (
            patch("review_sensei.providers.transport._DNS_SLOTS", slots),
            patch.object(threading.Thread, "start", side_effect=RuntimeError),
            patch("socket.socket") as connect,
            self.assertRaisesRegex(ProviderError, "resolver unavailable"),
            response_read_deadline(1),
        ):
            self.open(handler, "https")
        connect.assert_not_called()
        self.assertTrue(slots.acquire(blocking=False))
        slots.release()

    def test_deadline_includes_resolution_fallback_and_proxy_connect(self):
        handler, _ = self.handlers()[-1]
        now, timeouts, writes = [0.0], [], []

        def resolve(*args):
            now[0] += 0.125
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 8080))
                for ip in ("192.0.2.1", "192.0.2.2")
            ]

        def refuse(address):
            now[0] += 0.25
            raise ConnectionRefusedError()

        def upload(data):
            writes.append(data)
            now[0] += 0.25

        with (
            self.transport() as first,
            self.transport(body=io.BytesIO(b"HTTP/1.1 200 OK\r\n\r\n")) as second,
            patch("review_sensei.providers.transport.monotonic", lambda: now[0]),
            patch("socket.getaddrinfo", side_effect=resolve),
            patch("socket.socket", side_effect=[first, second]),
            patch.object(ssl.SSLContext, "wrap_socket") as wrap,
        ):
            first.connect = refuse
            first.settimeout = second.settimeout = timeouts.append
            second.sendall = upload
            request = Request("https://synthetic.test/", data=b"synthetic")
            request.set_proxy("proxy.test:8080", "https")
            request.timeout = 1
            wrap.return_value = second
            with self.assertRaises(URLError) as failure, response_read_deadline(1):
                handler.https_open(request)
            self.assertIsInstance(failure.exception.reason, TimeoutError)
            self.assertEqual(timeouts[:2], [0.875, 0.625])
            self.assertIn(0.375, timeouts)
            self.assertEqual(timeouts[-1], 0.125)
            self.assertTrue(first.closed and second.closed)
            self.assertTrue(writes[0].startswith(b"CONNECT synthetic.test:443 "))
            self.assertTrue(writes[1].startswith(b"POST / "))
            self.assertEqual(writes[2:], [b"synthetic"])
            self.assertEqual(wrap.call_args.kwargs["server_hostname"], "synthetic.test")

    def test_urllib_deadline_consumes_setup_time_and_resets_after_timeout(self):
        handler, scheme = self.handlers()[-1]
        now, timeouts = [0.0], []
        with patch("review_sensei.providers.transport.monotonic", lambda: now[0]):
            with self.transport() as sock, response_read_deadline(1):
                sock.settimeout = timeouts.append
                now[0] += 0.25
                with self.open(handler, scheme) as response:
                    self.assertEqual(response.read(), b"abc")
                self.assertEqual(timeouts[0], 0.75)
                self.assertTrue(sock.file.closed)
            with self.assertRaises(TimeoutError), response_read_deadline(1):
                now[0] += 1
            # A subsequent ordinary request has no deadline wrapper.
            with self.transport() as ordinary, self.open(handler, scheme) as response:
                self.assertEqual(response.read(), b"abc")
                self.assertFalse(hasattr(ordinary, "settimeout"))


if __name__ == "__main__":
    unittest.main()
