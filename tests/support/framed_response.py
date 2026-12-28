"""Synthetic provider replies parsed by the standard HTTP client."""

import io
from http.client import HTTPResponse
from unittest.mock import Mock

from review_sensei.providers.transport import _CancellationSafeHTTPSConnection


def framed_response(body: bytes, status: int = 200) -> HTTPResponse:
    sock = Mock()
    headers = f"HTTP/1.1 {status} Synthetic\r\nContent-Length: {len(body)}\r\n\r\n"
    sock.makefile.return_value = io.BytesIO(headers.encode("ascii") + body)
    # Construct inside the active request, using the real timed socket reader.
    response = _CancellationSafeHTTPSConnection.response_class(sock, method="POST")
    response.begin()
    return response


def fixture_chat_adapter(adapter, respond, **settings):
    """Replace network I/O only in the offline fixture, after normal admission."""
    provider = adapter(**settings)
    provider._safe_opener.open = respond
    return provider
