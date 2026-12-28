"""Defer a CLI cancellation only across synchronous resource construction."""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass


@dataclass
class _Pending:
    requested: bool = False


_pending: ContextVar[_Pending | None] = ContextVar("cli_interrupt", default=None)


def request_interrupt() -> None:
    pending = _pending.get()
    if pending is None:
        raise KeyboardInterrupt
    pending.requested = True


@contextmanager
def defer_interrupt() -> Iterator[None]:
    """Deliver any pending interrupt after the outermost guard exits."""
    pending = _Pending()
    token = _pending.set(pending)
    try:
        yield
    finally:
        _pending.reset(token)
        if pending.requested:
            request_interrupt()
