"""Closed, non-authoritative reasons for unprocessed decision candidates."""

from enum import Enum

from .errors import ProviderError, ReviewInputError


class DecisionReason(str, Enum):
    TRANSPORT_TIMEOUT = "transport_timeout"
    TRANSPORT_ERROR = "transport_error"
    HTTP_ERROR = "http_error"
    REFUSAL = "refusal"
    INVALID_RESPONSE = "invalid_response"
    DEADLINE = "deadline_exceeded"
    BUDGET = "budget_exhausted"
    PACKET = "packet_too_large"
    ANALYSIS = "analysis_incomplete"
    UNKNOWN = "unclassified"


class DecisionUnavailable(ProviderError):
    def __init__(self, reason: DecisionReason, message: str):
        super().__init__(message)
        self.reason = reason


class DecisionAnswerError(ReviewInputError):
    def __init__(self, reason: DecisionReason, *, refused_subject: str | None = None):
        super().__init__(reason.value)
        self.refused_subject = refused_subject
        self.reason = reason
