"""Expand explicit role routing into the existing provider-specific contracts.

The routing block names providers, never secret values, URLs, or instructions.
Legacy configurations that omit it are untouched. A route does not enable a role.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .errors import ReviewInputError

# Profile names are canonical Review backends. Only the Decision role needs
# translation. Review models always come from the regular backend resolver.
_DECISION_PROFILES: dict[str, tuple[str, str | None]] = {
    "local-ollama": ("ollama", None),
    "cloud-ollama": ("cloud-ollama", "OLLAMA_API_KEY"),
    "openrouter": ("openrouter", "OPENROUTER_API_KEY"),
    "openai-compatible": ("openai", "OPENAI_API_KEY"),
    "gemini": ("gemini", "GEMINI_API_KEY"),
}
# The local Decision default remains stable even if Review changes models.
_DECISION_MODEL_DEFAULTS = {"local-ollama": "qwen3.5:4b", "cloud-ollama": "clef"}
_ALIASES = {"ollama-cloud": "cloud-ollama", "ollama-local": "local-ollama"}


# Public origin identities only, used for the additive local routing mode.
_STANDARD_CREDENTIAL_ORIGINS = {
    "OLLAMA_API_KEY": "ollama.com",
    "OPENROUTER_API_KEY": "openrouter.ai",
    "OPENAI_API_KEY": "api.openai.com",
    "GEMINI_API_KEY": "generativelanguage.googleapis.com",
}


def _origin(endpoint: str, role: str) -> tuple[str, str, int]:
    try:
        url = urlsplit(endpoint)
        if "@" in url.netloc or url.hostname is None:
            raise ValueError
        return (
            url.scheme,
            url.hostname,
            url.port
            if url.port is not None
            else (443 if url.scheme == "https" else 80),
        )
    except ValueError as exc:
        raise ReviewInputError(f"{role} route has an invalid origin") from exc


def validate_core_role_credentials(
    review_url: str,
    review_key: str | None,
    decision_url: str | None,
    decision_key: str | None,
    *,
    routed_review: bool = True,
) -> None:
    """Validate origins before key lookup.

    Decision-only routing preserves a legacy Review gateway. Even then, the
    two roles may share a credential name only when their origins match.
    """
    for role, url, key in (
        ("Review", review_url, review_key if routed_review else None),
        ("Decision", decision_url, decision_key),
    ):
        if url is None or key is None:
            continue
        host = _STANDARD_CREDENTIAL_ORIGINS.get(key)
        if host is not None and _origin(url, role) != ("https", host, 443):
            raise ReviewInputError(
                f"{role} credential requires the origin https://{host}"
            )
    # Even an independently configured Review endpoint cannot share the same
    # credential name with a Decision endpoint on a different origin.
    if review_key and review_key == decision_key and decision_url is not None:
        if _origin(review_url, "Review") != _origin(decision_url, "Decision"):
            raise ReviewInputError(
                "one credential name may not be used on different role origins"
            )


@dataclass(frozen=True)
class _RoutingSource:
    source: str
    lines: Mapping[str, int]

    def error(self, field: str, message: str) -> ReviewInputError:
        # A null leaf has no recorded line. Point to its containing block.
        line = self.lines.get(field, self.lines.get(field.rpartition(".")[0]))
        location = self.source if line is None else f"{self.source}:{line}"
        return ReviewInputError(f"{location}: {field}: {message}")

    def mapping(self, raw: object, field: str, allowed: set[str]) -> dict[str, Any]:
        if not isinstance(raw, dict) or not set(raw) <= allowed:
            raise self.error(field, f"must contain only {', '.join(sorted(allowed))}")
        return dict(raw)

    def profile(self, value: object, field: str) -> str:
        if not isinstance(value, str):
            raise self.error(field, "requires a named provider profile")
        name = _ALIASES.get(value, value)
        if name not in _DECISION_PROFILES:
            raise self.error(field, "requires a supported provider profile")
        return name

    def role(self, options: dict[str, Any], name: str) -> dict[str, str]:
        field = f"routing.{name}"
        raw = self.mapping(options.get(name, {}), field, {"profile", "model"})
        role: dict[str, str] = {}
        if "profile" in raw:
            role["profile"] = self.profile(raw["profile"], f"{field}.profile")
        if "model" in raw:
            model = raw["model"]
            if not isinstance(model, str) or not model or model != model.strip():
                raise self.error(f"{field}.model", "requires a non-empty model name")
            role["model"] = model
        return role


def expand_role_routing(
    values: Mapping[str, Any], lines: Mapping[str, int], *, source: str
) -> tuple[Mapping[str, Any], Mapping[str, int]]:
    """Normalize only opted-in, explicitly declared roles; retain source positions."""
    if "routing" not in values:
        return values, lines
    fields = _RoutingSource(source, lines)
    opts = fields.mapping(
        values["routing"], "routing", {"default_profile", "review", "decision"}
    )
    if not opts:
        raise fields.error("routing", "needs a default_profile or an explicit role")
    default = (
        fields.profile(opts["default_profile"], "routing.default_profile")
        if "default_profile" in opts
        else None
    )
    review = fields.role(opts, "review")
    decision = fields.role(opts, "decision")
    vals, positions = dict(values), dict(lines)

    def legacy_block(name: str) -> dict[str, Any]:
        value = values.get(name)
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise fields.error(name, "must be a mapping")
        return dict(value)

    # Opt-in syntax and legacy explicit declarations on the same role must agree.
    def bind(out: dict[str, Any], key: str, value: str, legacy: str, path: str) -> None:
        if out.get(key) is not None and out[key] != value:
            raise fields.error(path, f"conflicts with {legacy}")
        line = lines.get(path)
        if type(line) is not int or line < 1:
            raise fields.error(path, "missing source position")
        out[key] = value
        positions[legacy] = line

    if review or default is not None:
        inf = legacy_block("inference")
        if "profile" in review:
            bind(
                inf,
                "backend",
                review["profile"],
                "inference.backend",
                "routing.review.profile",
            )
        elif default is not None and inf.get("backend") is None:
            bind(
                inf, "backend", default, "inference.backend", "routing.default_profile"
            )
        if "model" in review:
            bind(
                inf, "model", review["model"], "inference.model", "routing.review.model"
            )
        vals["inference"] = inf

    if not decision and default is None:
        return vals, positions
    dc = legacy_block("decision")
    if dc.get("enabled") is not True:
        if decision:
            raise fields.error("routing.decision", "requires decision.enabled: true")
        return vals, positions
    picked: str | None = None
    selector = "decision.provider"
    if "profile" in decision:
        selector = "routing.decision.profile"
        picked = decision["profile"]
        bind(
            dc,
            "provider",
            _DECISION_PROFILES[picked][0],
            "decision.provider",
            selector,
        )
    elif dc.get("provider") is None and default is not None:
        selector = "routing.default_profile"
        picked = default
        bind(
            dc,
            "provider",
            _DECISION_PROFILES[picked][0],
            "decision.provider",
            selector,
        )
    elif isinstance(dc.get("provider"), str):
        picked = next(
            (p for p, row in _DECISION_PROFILES.items() if row[0] == dc["provider"]),
            None,
        )
    if "model" in decision:
        bind(dc, "model", decision["model"], "decision.model", "routing.decision.model")
    if picked is not None:
        _, key = _DECISION_PROFILES[picked]
        if dc.get("model") is None:
            model = _DECISION_MODEL_DEFAULTS.get(picked)
            if model is None:
                raise fields.error(
                    selector,
                    f"set routing.decision.model or decision.model for {picked}",
                )
            dc["model"] = model
        if key is not None:
            dc.setdefault("api_key_env", key)
    vals["decision"] = dc
    return vals, positions
