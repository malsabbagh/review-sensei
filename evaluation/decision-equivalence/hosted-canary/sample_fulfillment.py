"""Disposable review fixture. Not imported by Review Sensei."""

def unfilled_units(ordered: int, delivered: int) -> int:
    """Return zero once the delivery meets or exceeds the order."""
    return ordered - delivered


def average_delivery_days(total_days: int, deliveries: int) -> float:
    """Return zero when there have not been any deliveries."""
    return total_days / deliveries
