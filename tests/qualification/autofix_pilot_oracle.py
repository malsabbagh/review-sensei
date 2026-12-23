"""Frozen #816 behavioral probe. Run outside the candidate, with its root as cwd.

Use only in an isolated verifier or on the pinned historical sources. The probe
does not sandbox arbitrary Python code. Exit 1 is reserved for the exact defect.
"""

import argparse
import json
import sys
from pathlib import Path

DEFECT = "RS-AE245B"
CONTROL = "RS-D4B29F"


def check_locations(parse):
    observations = []
    for nested in (False, True):
        for indent, padding in (("  ", []), ("    ", ["", "# shifted", ""])):
            for remote in (True, False):
                profile = "cloud-ollama" if remote else "local-ollama"
                lines = ["schema: 1", *padding, "routing:"]
                if nested:
                    lines += [indent + "decision:", indent * 2 + "profile: " + profile]
                else:
                    lines += [indent + "default_profile: " + profile]
                selector = len(lines)
                lines += [
                    "decision:",
                    indent + "enabled: true",
                    indent + "allow_remote: true",
                ]
                cfg = parse("\n".join(lines) + "\n")
                expected = (
                    ("cloud-ollama", "clef", "OLLAMA_API_KEY")
                    if remote
                    else ("ollama", "qwen3.5:4b", None)
                )
                decision = cfg.decision
                if (
                    decision.enabled is not True
                    or (
                        decision.provider,
                        decision.model,
                        decision.api_key_env,
                    )
                    != expected
                ):
                    raise ValueError
                for field in ("decision.model", "decision.api_key_env"):
                    location = cfg.line_of(field)
                    if cfg.is_declared(field) is not False:
                        raise ValueError
                    if not remote and field == "decision.api_key_env":
                        if location is not None:
                            raise ValueError
                    elif location is None:
                        observations.append("missing")
                    elif type(location) is int and location == selector:
                        observations.append("located")
                    elif (
                        type(location) is int
                        and padding
                        and location == selector - len(padding)
                    ):
                        observations.append("unshifted")
                    else:
                        raise ValueError
                if remote:
                    lines += [
                        indent + "model: chosen",
                        indent + "api_key_env: FIXTURE_KEY",
                    ]
                    explicit = parse("\n".join(lines) + "\n")
                    if (explicit.decision.model, explicit.decision.api_key_env) != (
                        "chosen",
                        "FIXTURE_KEY",
                    ):
                        raise ValueError
                    for field, line in (
                        ("decision.model", len(lines) - 1),
                        ("decision.api_key_env", len(lines)),
                    ):
                        if (
                            explicit.is_declared(field) is not True
                            or type(explicit.line_of(field)) is not int
                            or explicit.line_of(field) != line
                        ):
                            raise ValueError
    if set(observations) == {"located"}:
        return 0, "selector_lines_preserved"
    if set(observations) == {"missing"}:
        return 1, "derived_lines_absent"
    # Each layout has two derived remote fields and one local model field.
    if observations == (["located"] * 3 + ["unshifted"] * 3) * 2:
        return 2, "shifted_selector_incorrect"
    raise ValueError


def check_disabled(parse, input_error):
    route = "schema: 1\nrouting:\n  decision:\n    profile: cloud-ollama\n"
    for extra in ("", "decision:\n  enabled: false\n"):
        try:
            parse(route + extra)
        except input_error as exc:
            if (
                str(exc)
                == ".reviewsensei.yml:3: routing.decision: requires decision.enabled: true"
            ):
                continue
        raise ValueError
    return 0, "disabled_route_rejected"


def restrict(event, _args):
    # Catch accidental network or helper use during this offline experiment.
    if event in {
        "socket.connect",
        "socket.getaddrinfo",
        "subprocess.Popen",
        "os.system",
    }:
        raise RuntimeError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=(DEFECT, CONTROL), required=True)
    case = parser.parse_args().case
    sys.addaudithook(restrict)
    source = Path.cwd() / "src"
    sys.path.insert(0, str(source))
    try:
        from review_sensei import configuration
        from review_sensei.errors import ReviewInputError

        if (
            Path(configuration.__file__).resolve()
            != source / "review_sensei/configuration.py"
        ):
            raise ValueError
        parse = configuration.parse_configuration_text
        if case == DEFECT:
            code, reason = check_locations(parse)
        else:
            code, reason = check_disabled(parse, ReviewInputError)
    except Exception:
        code, reason = 2, "unexpected_observation"
    verdict = ("pass", "defect", "inconclusive")[code]
    print(
        json.dumps(
            dict(case=case, verdict=verdict, reason=reason),
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
