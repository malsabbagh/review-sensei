"""Synthetic provider replies parsed by the standard HTTP client."""

import io
from http.client import HTTPResponse
from unittest.mock import Mock


def framed_response(body: bytes, status: int = 200) -> HTTPResponse:
    sock = Mock()
    headers = f"HTTP/1.1 {status} Synthetic\r\nContent-Length: {len(body)}\r\n\r\n"
    sock.makefile.return_value = io.BytesIO(headers.encode("ascii") + body)
    response = HTTPResponse(sock, method="POST")
    response.begin()
    return response
