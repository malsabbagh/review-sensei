"""Absolute deadline checks through the built-in OpenRouter opener without network I/O."""

import io
import socket
import ssl
from collections import deque
from urllib import request as urllib_request

import pytest

from review_sensei import request_packing
from review_sensei.errors import ProviderError
from review_sensei.models import ProviderRequest
from review_sensei.providers import openrouter, transport


class _DripFeed(io.RawIOBase):
    def __init__(self, chunks, delay, clock):
        self.chunks = deque(chunks)
        self.delay = delay
        self.clock = clock
        self.timeout = 1.0
        self.received = 0

    def readable(self):
        return True

    def readinto(self, buffer):
        if not self.chunks:
            return 0
        if self.delay > self.timeout:
            self.clock[0] += self.timeout
            raise TimeoutError("synthetic socket timed out")
        chunk = self.chunks.popleft()
        assert len(chunk) <= len(buffer)
        self.clock[0] += self.delay
        self.received += 1
        buffer[: len(chunk)] = chunk
        return len(chunk)


class _Socket:
    def __init__(self, raw):
        self.raw = raw
        self.stream = io.BufferedReader(raw)
        self.closed = False

    def settimeout(self, timeout):
        self.raw.timeout = timeout

    def connect(self, _address):
        pass

    def setsockopt(self, *_args):
        pass

    def sendall(self, _data):
        pass

    def makefile(self, *_args):
        return self.stream

    def close(self):
        self.closed = True


@pytest.mark.parametrize(
    ("phase", "delay", "authorization_delay", "expires"),
    [
        ("headers", 0.4, 0, True),
        ("body", 0.4, 0, True),
        ("body", 0.27, 0.25, True),
        ("body", 0.25, 0, False),
    ],
    ids=(
        "slow-headers",
        "slow-body",
        "authorization-consumes-budget",
        "before-deadline",
    ),
)
def test_builtin_openrouter_bounds_the_whole_response(
    monkeypatch, phase, delay, authorization_delay, expires
):
    clock = [0.0]
    body = b'{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}'
    status = b"HTTP/1.1 200 OK\r\n"
    headers = b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
    chunks = (
        (status, headers[:-2], b"\r\n" + body)
        if phase == "headers"
        else (status + headers, body[:4], body[4:])
    )
    raw = _DripFeed(chunks, delay, clock)
    sock = _Socket(raw)

    def create_connection(address, timeout, _source_address):
        sock.settimeout(timeout)
        sock.connect(address)
        return sock

    authorize = openrouter.authorize_http_send

    def authorize_after_wait(outbound):
        clock[0] += authorization_delay
        return authorize(outbound)

    monkeypatch.setattr(urllib_request, "getproxies", dict)
    monkeypatch.setattr(request_packing, "monotonic", lambda: clock[0])
    monkeypatch.setattr(transport, "monotonic", lambda: clock[0])
    monkeypatch.setattr(openrouter, "authorize_http_send", authorize_after_wait)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    monkeypatch.setattr(socket, "socket", lambda *_: sock)
    monkeypatch.setattr(
        transport,
        "_resolve_before",
        lambda *_: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.1", 443))],
    )
    monkeypatch.setattr(
        ssl.SSLContext, "wrap_socket", lambda _context, _socket, **_: sock
    )
    provider = openrouter.OpenRouterProvider(
        model="anthropic/claude-3.5-sonnet",
        api_key="synthetic-key",
        routing_policy=openrouter.OpenRouterRoutingPolicy("anthropic"),
        timeout_seconds=1,
    )

    if expires:
        with pytest.raises(
            ProviderError, match="OpenRouter request timed out"
        ) as error:
            provider.complete(ProviderRequest(prompt="synthetic review"))
        assert error.value.transient
        assert clock[0] == pytest.approx(1.0)
        assert raw.received == 2
    else:
        assert (
            provider.complete(ProviderRequest(prompt="synthetic review")).text == "ok"
        )
        assert clock[0] == pytest.approx(0.75)
        assert raw.received == 3
    assert sock.closed
    assert sock.stream.closed
    assert raw.closed
