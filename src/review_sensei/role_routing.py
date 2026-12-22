"""Expand explicit role routing into the existing provider-specific contracts.

The routing block names providers, never secret values, URLs, or instructions.
Legacy configurations that omit it are untouched. A route does not enable a role.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from .errors import ReviewInputError
from .provider_config import DEFAULT_LOCAL_MODEL

# Canonical configuration names for review and Decision differ for two providers.
# These are role-appropriate packaged examples, not claims of account availability.
# OpenRouter also needs a separately selected upstream; never guess the upstream.
_PROFILES = {
    "local-ollama": ("ollama", DEFAULT_LOCAL_MODEL, None),
    "cloud-ollama": ("cloud-ollama", "clef", "OLLAMA_API_KEY"),
    "openrouter": ("openrouter", None, "OPENROUTER_API_KEY"),
    "openai-compatible": ("openai", None, "OPENAI_API_KEY"),
    "gemini": ("gemini", None, "GEMINI_API_KEY"),
}
_ALIASES = {"ollama-cloud": "cloud-ollama", "ollama-local": "local-ollama"}


# Public origin identities only, used for the additive local routing mode.
_STANDARD_CREDENTIAL_ORIGINS = {
    "OLLAMA_API_KEY": "ollama.com",
    "OPENROUTER_API_KEY": "openrouter.ai",
    "OPENAI_API_KEY": "api.openai.com",
    "GEMINI_API_KEY": "generativelanguage.googleapis.com",
}


def _origin(endpoint: str) -> tuple[str, str | None, int | None]:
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
        raise ReviewInputError("role route has an invalid origin") from exc


def validate_core_role_credentials(
    review_url: str,
    review_key: str | None,
    decision_url: str | None,
    decision_key: str | None,
) -> None:
    """Reject accidental cross-origin reuse before reading any secret values."""
    for url, key in ((review_url, review_key), (decision_url, decision_key)):
        if url is not None and key in _STANDARD_CREDENTIAL_ORIGINS:
            if _origin(url) != ("https", _STANDARD_CREDENTIAL_ORIGINS[str(key)], 443):
                raise ReviewInputError(
                    "provider credential does not belong to this role's selected origin"
                )
    if review_key and review_key == decision_key and decision_url is not None:
        if _origin(review_url) != _origin(decision_url):
            raise ReviewInputError(
                "one credential name may not be used on different role origins"
            )


def _mapping(raw: object, label: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(raw, dict) or not set(raw) <= allowed:
        raise ReviewInputError(
            f"{label} must contain only: {', '.join(sorted(allowed))}"
        )
    return dict(raw)


def _profile(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ReviewInputError(f"{label} requires a named provider profile")
    value = _ALIASES.get(value, value)
    if value not in _PROFILES:
        raise ReviewInputError(f"{label} requires a supported provider profile")
    return value


def _check_model(value: object, label: str) -> None:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ReviewInputError(f"{label} must be an explicit non-empty model name")


def expand_role_routing(
    values: Mapping[str, Any], lines: Mapping[str, int]
) -> tuple[Mapping[str, Any], Mapping[str, int]]:
    """Normalize only opted-in, explicitly declared roles; retain source positions."""
    if "routing" not in values:
        return values, lines
    opts = _mapping(
        values["routing"], "routing", {"default_profile", "review", "decision"}
    )
    if not opts:
        raise ReviewInputError("routing needs a default_profile or an explicit role")
    default = (
        _profile(opts["default_profile"], "routing.default_profile")
        if "default_profile" in opts
        else None
    )
    review = _mapping(opts.get("review", {}), "routing.review", {"profile", "model"})
    decision = _mapping(
        opts.get("decision", {}), "routing.decision", {"profile", "model"}
    )
    vals, positions = dict(values), dict(lines)
    raw_inf = values.get("inference", {})
    if not isinstance(raw_inf, dict):
        raise ReviewInputError("inference must be a mapping")
    inf = dict(raw_inf)

    # Opt-in syntax and legacy explicit declarations on the same role must agree.
    def bind(out: dict, key: str, value: Any, legacy: str, source: str) -> None:
        if key in out and out[key] != value:
            raise ReviewInputError(f"conflicting {legacy} and {source}; select one")
        out[key] = value
        if source in lines:
            positions[legacy] = lines[source]

    if "profile" in review:
        bind(
            inf,
            "backend",
            _profile(review["profile"], "routing.review.profile"),
            "inference.backend",
            "routing.review.profile",
        )
    elif default is not None and "backend" not in inf:
        bind(inf, "backend", default, "inference.backend", "routing.default_profile")
    if "model" in review:
        _check_model(review["model"], "routing.review.model")
        bind(inf, "model", review["model"], "inference.model", "routing.review.model")
    vals["inference"] = inf

    raw_dec = values.get("decision", {})
    if not isinstance(raw_dec, dict):
        raise ReviewInputError("decision must be a mapping")
    dc = dict(raw_dec)
    if dc.get("enabled") is not True:
        if decision:
            raise ReviewInputError("routing.decision requires decision.enabled: true")
        return vals, positions
    picked: str | None = None
    if "profile" in decision:
        picked = _profile(decision["profile"], "routing.decision.profile")
        bind(
            dc,
            "provider",
            _PROFILES[picked][0],
            "decision.provider",
            "routing.decision.profile",
        )
    elif "provider" not in dc and default is not None:
        picked = default
        bind(
            dc,
            "provider",
            _PROFILES[picked][0],
            "decision.provider",
            "routing.default_profile",
        )
    elif isinstance(dc.get("provider"), str):
        picked = next(
            (p for p, row in _PROFILES.items() if row[0] == dc["provider"]), None
        )
    if "model" in decision:
        _check_model(decision["model"], "routing.decision.model")
        bind(dc, "model", decision["model"], "decision.model", "routing.decision.model")
    if picked is not None:
        _, model, key = _PROFILES[picked]
        if "model" not in dc:
            if model is None:
                raise ReviewInputError(
                    f"set a qualified Decision model for {picked}; the Review model is not inherited"
                )
            dc["model"] = model
        if key is not None:
            dc.setdefault("api_key_env", key)
            # Explicit remote permission remains mandatory. Selecting a review
            # provider alone is not permission to send a Decision payload.
    vals["decision"] = dc
    return vals, positions
