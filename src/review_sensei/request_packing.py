"""Pure provider wire encoding shared by review and Decision adapters."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class EncodedRequest:
    """Exact POST target and bytes, without headers, credentials or transport I/O."""

    provider: str
    model: str | None
    endpoint: str = field(repr=False)
    body: bytes = field(repr=False)
    output_tokens: int | None = None
