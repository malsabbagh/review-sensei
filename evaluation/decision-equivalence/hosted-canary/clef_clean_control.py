"""Synthetic clean control for the #161 hosted Clef canary."""


def clamp_non_negative(value: int, maximum: int) -> int:
    """Return ``value`` clamped to the inclusive range ``[0, maximum]``.

    Args:
        value: Non-negative integer to clamp.
        maximum: Non-negative inclusive upper bound.

    Returns:
        ``value`` when ``0 <= value <= maximum``, otherwise ``maximum``.

    Raises:
        ValueError: If either argument is a ``bool``, not an ``int``, or negative.
    """
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("value must be a non-negative int")
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 0:
        raise ValueError("maximum must be a non-negative int")
    return value if value <= maximum else maximum
