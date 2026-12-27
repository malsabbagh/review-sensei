"""Small, fail-closed proof of non-executable v6 workflow changes.

The signer repeats this proof with just the standard library. This is not a
general YAML/shell equivalence checker or a writer-drain witness.
"""

from __future__ import annotations

import re

CALLER = ".github/workflows/review-sensei-review.yml"
CALLABLE = ".github/workflows/review-sensei-v6.yml"

_NAME = re.compile(rb"name: [A-Za-z0-9][A-Za-z0-9 .,_()/\-]*\n")
_INPUTS = b"on:\n  workflow_call:\n    inputs:\n"
_SECRETS = b"    secrets:\n"
_INPUT_NAME = rb"[a-z][a-z0-9_]*"
_INPUT_KEY = re.compile(rb"^      (" + _INPUT_NAME + rb"):\n", re.MULTILINE)
_OPTIONAL_DECLARATION = re.compile(
    rb"      (" + _INPUT_NAME + rb"):\n"
    rb"(?:        description: [A-Za-z0-9][A-Za-z0-9 .,/_()\-]*\n)?"
    rb"        required: false\n"
    rb"        default: ''\n"
    rb"        type: string\n"
)
# The unchanged body may only read named input properties; an expression that
# inspects the context as a whole (toJSON(inputs), inputs[key], etc.) can
# observe newly declared keys. Reject that even if no added key is mentioned.
_EXPRESSION = re.compile(rb"\$\{\{(.*?)\}\}", re.DOTALL)
_INPUT_CONTEXT = re.compile(rb"(?<![A-Za-z0-9_-])inputs(?![A-Za-z0-9_-])", re.I)
_NAMED_PROPERTY = re.compile(rb"\s*\.\s*(" + _INPUT_NAME + rb")\b", re.I)


def _canonical_header(raw: bytes) -> bytes:
    """Ignore plain prose before on:, not setup/channel markers or script text."""
    lines = raw.splitlines(keepends=True)
    retained = []
    named = False
    for index, line in enumerate(lines):
        if line == b"on:\n" and named:
            return b"".join(retained + lines[index:])
        if _NAME.fullmatch(line) and not named:
            retained.append(line)
            named = True
        elif re.fullmatch(rb"#[ -~]*\n", line) or line == b"\n":
            if b":" in line or line.lower().startswith(b"# reviewsensei"):
                retained.append(line)
        else:
            break
    return raw


def _input_section(raw: bytes) -> tuple[bytes, bytes, bytes] | None:
    prefix, marker, after = raw.partition(_INPUTS)
    section, end, body = after.partition(_SECRETS)
    if not marker or not end or not section.endswith(b"        type: string\n"):
        return None
    return prefix + marker, section, end + body


def _unobserved_options(prior: bytes, current: bytes) -> bool:
    old, new = _input_section(prior), _input_section(current)
    if old is None or new is None:
        return False
    old_prefix, old_inputs, old_body = old
    new_prefix, new_inputs, new_body = new
    if (
        old_prefix != new_prefix
        or old_body != new_body
        or not new_inputs.startswith(old_inputs)
    ):
        return False
    tail = new_inputs[len(old_inputs) :]
    old_names = {name.lower() for name in _INPUT_KEY.findall(old_inputs)}
    added = set()
    while tail:
        item = _OPTIONAL_DECLARATION.match(tail)
        if item is None or item[1] in old_names or item[1] in added:
            return False
        added.add(item[1])
        tail = tail[item.end() :]
    if not added:
        return False

    # Inspect the complete unchanged runtime text, including expressions without
    # interpolation delimiters (for example an if: condition). A prose mention
    # is conservatively a hold too unless demonstrably outside the YAML values.
    for expression in _EXPRESSION.findall(old_body):
        for match in _INPUT_CONTEXT.finditer(expression):
            reference = _NAMED_PROPERTY.match(expression, match.end())
            if reference is None or reference[1].lower() in added:
                return False
    # The interpolation scan handles multi-line expressions. For the rest,
    # avoid guessing how an unwrapped expression or a folded scalar evaluates.
    # Only named-property runtime reads are admitted (prose step names are data).
    remainder = _EXPRESSION.sub(b"", old_body)
    remainder = re.sub(rb"^ *- name: [^\n]*$", b"", remainder, flags=re.MULTILINE)
    for match in _INPUT_CONTEXT.finditer(remainder):
        reference = _NAMED_PROPERTY.match(remainder, match.end())
        if reference is None or reference[1].lower() in added:
            return False
    return True


def prove(path: str, prior: bytes, current: bytes) -> str | None:
    """Return the accepted proof class, or None for any unproven change."""
    if prior == current:
        return "unchanged"
    prior, current = _canonical_header(prior), _canonical_header(current)
    if prior == current:
        return "header-documentation-only"
    if path == CALLABLE and _unobserved_options(prior, current):
        return "unobserved-empty-default-inputs"
    return None


def parsed_proof_matches(proof: str, old: dict, new: dict) -> bool:
    """Independently check the lexical proof against workflow data in admission."""
    if proof == "header-documentation-only":
        return old == new
    try:
        old_inputs = old["on"]["workflow_call"]["inputs"]
        new_inputs = new["on"]["workflow_call"]["inputs"]
        added = new_inputs.keys() - old_inputs.keys()
    except (AttributeError, KeyError, TypeError):
        return False
    if not added:
        return False
    for name in added:
        del new_inputs[name]
    return old == new


def proven_incompatible(prior: dict, current: dict) -> bool:
    """Read-only diagnosis: distinguish proven ABI breaks from unknown effects."""
    old = prior.get("on")
    new = current.get("on")
    if not isinstance(old, dict) or not isinstance(old.get("workflow_call"), dict):
        return False  # The historical contract is not available for comparison.
    if not isinstance(new, dict) or not isinstance(new.get("workflow_call"), dict):
        return True  # Existing reusable callers can no longer invoke it.
    for section in ("inputs", "secrets", "outputs"):
        old_items = old["workflow_call"].get(section, {})
        new_items = new["workflow_call"].get(section, {})
        if not isinstance(old_items, dict) or not isinstance(new_items, dict):
            return False
        if not old_items.keys() <= new_items.keys():
            return True
        if section == "outputs":
            continue
        for name, after in new_items.items():
            before = old_items.get(name, {})
            if not isinstance(before, dict) or not isinstance(after, dict):
                return False
            if before.get("required") is not True and after.get("required") is True:
                return True
            if section == "inputs" and name in old_items:
                kind = before.get("type")
                if kind != after.get("type"):
                    return True
                implicit = {"boolean": False, "number": 0, "string": ""}.get(kind)
                first = before.get("default", implicit)
                second = after.get("default", implicit)
                if type(first) is not type(second) or first != second:
                    return True
    return False
