"""One subordinate decision/verification allowance over the original tracker."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .budgets import MAX_TOTAL_OUTPUT_BYTES
from .decision_configuration import DecisionConfiguration
from .decision_diagnostics import DecisionReason, DecisionUnavailable
from .errors import ReviewInputError
from .outbound_privacy import OutboundPrivacyRefused, require_model_response_clean
from .outcomes import ResourceBudgetTracker
from .provider_usage import (
    admit_provider_usage,
    mark_opaque_dispatch,
    mark_provider_response_received,
)
from .request_packing import RequestHeld, check_decision_body
from .stage_limits import StageLimits


@dataclass
class DecisionExecution:
    tracker: ResourceBudgetTracker
    settings: DecisionConfiguration
    total_call_limit: int
    calls: int = 0
    input_bytes: int = 0
    output_bytes: int = 0
    output_reserved: int = 0
    _output_bound_exceeded: bool = field(default=False, init=False)
    started_ms: int = 0
    total_input_limit: int | None = None
    total_output_limit: int = MAX_TOTAL_OUTPUT_BYTES

    # Original absolute deadline, when this is a qualified exception pass.
    # Legacy execution keeps its existing monotonic admission unchanged.
    wall_deadline_ms: int | None = None
    wall_clock_ms: Callable[[], int] | None = None

    def __post_init__(self) -> None:
        if (self.wall_deadline_ms is None) != (self.wall_clock_ms is None):
            raise ReviewInputError("decision wall deadline requires its clock")
        self.started_ms = self.tracker.elapsed_ms()

    def remaining_seconds(self) -> float:
        deadline, clock = self.wall_deadline_ms, self.wall_clock_ms
        return min(
            self.tracker.remaining_seconds(),
            max(0.0, (deadline - clock()) / 1000)
            if deadline is not None and clock is not None
            else float("inf"),
            max(
                0.0,
                (self.settings.timeout_ms - self.tracker.elapsed_ms() + self.started_ms)
                / 1000,
            ),
        )

    def remaining_input_bytes(self) -> int:
        """Maximum UTF-8 payload at this point, without spending or resetting a budget."""
        candidates = [
            self.tracker.input_window(),
            self.settings.max_input_bytes - self.input_bytes,
        ]
        if self.total_input_limit is not None:
            candidates.append(self.total_input_limit - self.tracker.charged_input_bytes)
        return min(candidates)

    def remaining_response_bytes(self) -> int:
        """Maximum UTF-8 response reservation available for one next call."""
        return min(
            8192,
            self.tracker.budget.max_output_bytes,
            self.settings.max_output_bytes - self.output_reserved,
            self.total_output_limit
            - self.tracker.response_bytes
            - self.tracker.response_bytes_reserved,
        )

    def call_limit_reached(self, *, decision_api: bool) -> bool:
        return (
            not decision_api or self.tracker.count_decision_api_against_call_limit
        ) and self.tracker.metered_provider_calls >= self.total_call_limit

    def execute(self, payload: str, send: Callable[[float, int], str]) -> str:
        """Charge an actual Decision API request at the adapter boundary."""
        return self._execute(payload, send, decision_api=True)

    def execute_primary(
        self,
        payload: str,
        send: Callable[[float, int], str],
        *,
        stage_limits: StageLimits = StageLimits(),
    ) -> str:
        """Charge LLM verification to the LLM cap, even during Decision work."""
        return self._execute(
            payload, send, decision_api=False, stage_limits=stage_limits
        )

    def _execute(
        self,
        payload: str,
        send: Callable[[float, int], str],
        *,
        decision_api: bool,
        stage_limits: StageLimits = StageLimits(),
    ) -> str:
        payload = check_decision_body(payload)
        with self.tracker.dispatch_lock:
            if not decision_api and self.tracker.admit_stage(stage_limits):
                raise DecisionUnavailable(
                    DecisionReason.BUDGET, "verification stage budget exhausted"
                )
            response_limit = self._reserve(payload, decision_api=decision_api)
            if not decision_api:
                self.tracker.charge_stage(stage_limits)
            admit_provider_usage(if_unadmitted=True)
        if decision_api:
            # Extensions without a transport witness may refuse in the callback.
            mark_opaque_dispatch()
        try:
            raw = send(self.remaining_seconds(), response_limit)
        except RequestHeld:
            if decision_api:
                mark_opaque_dispatch(preflight_refused=True)
            raise
        if decision_api and isinstance(raw, str):
            mark_provider_response_received()
        with self.tracker.dispatch_lock:
            settled = self._settle(raw, response_limit)
        if decision_api:
            try:
                require_model_response_clean(settled, surface="decision_response")
            except OutboundPrivacyRefused:
                raise DecisionUnavailable(
                    DecisionReason.UNKNOWN,
                    "decision response privacy verification refused",
                ) from None
        return settled

    def _reserve(self, payload: str, *, decision_api: bool) -> int:
        if self._output_bound_exceeded:
            raise DecisionUnavailable(
                DecisionReason.BUDGET, "decision work budget exhausted"
            )
        size = len(payload.encode("utf-8"))
        response_limit = self.remaining_response_bytes()
        admission = (
            self.tracker.admit_decision_api_call(payload)
            if decision_api
            else self.tracker.admit_call(payload)
        )
        if admission == "deadline_exceeded" or self.remaining_seconds() <= 0:
            raise DecisionUnavailable(
                DecisionReason.DEADLINE, "decision work budget exhausted"
            )
        if (
            admission is not None
            or self.calls >= self.settings.max_calls
            or self.call_limit_reached(decision_api=decision_api)
            or size > self.remaining_input_bytes()
            or response_limit <= 0
            or self.tracker.transport_retries > 0
        ):
            raise DecisionUnavailable(
                DecisionReason.BUDGET, "decision work budget exhausted"
            )
        # Retain the entire output allowance on an unknown attempt. No retries.
        self.calls += 1
        self.input_bytes += size
        self.output_reserved += response_limit
        self.tracker.response_bytes_reserved += response_limit
        self.tracker.record_packed_request(size, size)
        if decision_api:
            self.tracker.decision_api_calls += 1
        return response_limit

    def _settle(self, raw: str, response_limit: int) -> str:
        if not isinstance(raw, str):
            raise DecisionUnavailable(
                DecisionReason.INVALID_RESPONSE, "decision response is invalid"
            )
        actual = len(raw.encode("utf-8"))
        self.tracker.record_response(raw)
        self.tracker.response_bytes_reserved -= response_limit
        self.output_bytes += actual
        self.output_reserved += actual - response_limit
        if actual > response_limit:
            # Preserve observed bytes and all prior unknown reservations. A
            # contract-violating adapter cannot reuse an understated allowance.
            self._output_bound_exceeded = True
            raise DecisionUnavailable(
                DecisionReason.BUDGET, "decision response exceeded its work bound"
            )
        if self.remaining_seconds() <= 0:
            raise DecisionUnavailable(
                DecisionReason.DEADLINE, "decision response exceeded its work bound"
            )
        return raw
