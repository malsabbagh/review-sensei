"""Decode native, transport-independent System One choice responses."""

from __future__ import annotations

import math
from collections.abc import Mapping

from ..decision_diagnostics import DecisionAnswerError, DecisionReason
from ..errors import ReviewInputError
from ..review_decision_contract import (
    PROBABILITY_TOLERANCE,
    ReviewDecisionAnswer,
    ReviewDecisionRequest,
    ReviewDecisionResponse,
)


def native_decision_response(
    request: ReviewDecisionRequest,
    value: dict,
    answers: list[ReviewDecisionAnswer],
    *,
    provider: str,
    requested_model: str,
    actual_provider: str | None = None,
) -> ReviewDecisionResponse:
    usage = value.get("usage")
    if not isinstance(usage, dict) or any(
        type(usage.get(key)) is not int for key in ("input_tokens", "output_tokens")
    ):
        raise ReviewInputError("decision usage is missing or invalid")
    result = ReviewDecisionResponse(
        request.digest(),
        provider,
        requested_model,
        value.get("model", ""),
        tuple(answers),
        actual_provider=actual_provider,
        input_tokens=usage["input_tokens"],
        output_tokens=usage["output_tokens"],
    )
    result.validate(request)
    return result


def _normalize_ollama_probabilities(values: dict) -> dict:
    """Normalize only drift explainable by Ollama's four-place wire rounding.

    This is specific to the native Ollama response. The shared validator still
    checks the complete labels, allowed choice, confidence, and normalized
    distribution. A larger deviation or an invalid entry is never repaired.
    """
    if not 2 <= len(values) <= 8 or any(
        type(p) not in (int, float) or not 0 <= p <= 1 or round(p, 4) != p
        for p in values.values()
    ):
        return values
    mass = math.fsum(values.values())
    drift = abs(mass - 1.0)
    if PROBABILITY_TOLERANCE < drift <= len(values) * 0.00005 + math.ulp(1.0):
        return {label: p / mass for label, p in values.items()}
    return values


def system_one_answers(
    request: ReviewDecisionRequest,
    value: object,
    *,
    ollama_model: str | None = None,
    answer_names: Mapping[str, str] | None = None,
) -> tuple[dict, list[ReviewDecisionAnswer]]:
    if not isinstance(value, dict) or not isinstance(value.get("answers"), dict):
        raise ReviewInputError("System One decision envelope is incomplete")
    if ollama_model is not None and value.get("model") != ollama_model:
        raise ReviewInputError("Ollama decision model conflicts")
    if answer_names is not None and set(answer_names) != set(value["answers"]):
        raise ReviewInputError("Ollama CLI answer inventory conflicts")
    answers = []
    subjects = {question.name: question.subject for question in request.questions}
    for wire_name, answer in value["answers"].items():
        name = wire_name if answer_names is None else answer_names[wire_name]
        subject = subjects.get(name)
        if (
            subject is not None
            and isinstance(answer, dict)
            and answer.get("type") == "refusal"
        ):
            raise DecisionAnswerError(DecisionReason.REFUSAL, refused_subject=subject)
        if not isinstance(answer, dict) or answer.get("type") != "choice":
            raise ReviewInputError("System One decision refused or is incomplete")
        probabilities = answer.get("probabilities")
        if ollama_model is not None and (
            probabilities is None or answer.get("confidence") is None
        ):
            raise ReviewInputError("Ollama choice distribution is missing")
        if probabilities is not None and not isinstance(probabilities, dict):
            raise ReviewInputError("System One probabilities are invalid")
        if ollama_model is not None and isinstance(probabilities, dict):
            probabilities = _normalize_ollama_probabilities(probabilities)
        answers.append(
            ReviewDecisionAnswer(
                name,
                answer.get("choice", ""),
                None if probabilities is None else tuple(probabilities.items()),
                answer.get("confidence"),
            )
        )
    return value, answers


def decode_ollama_system_one_response(
    request: ReviewDecisionRequest,
    value: object,
    *,
    provider: str,
    requested_model: str,
    expected_model: str,
    answer_names: Mapping[str, str] | None = None,
) -> ReviewDecisionResponse:
    if (request.provider, request.model) != (provider, requested_model):
        raise ReviewInputError("decision adapter identity conflicts")
    envelope, answers = system_one_answers(
        request, value, ollama_model=expected_model, answer_names=answer_names
    )
    return native_decision_response(
        request, envelope, answers, provider=provider, requested_model=requested_model
    )
