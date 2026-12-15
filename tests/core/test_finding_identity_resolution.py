import ast
import unittest

from review_sensei.disposition import (
    FindingIdentity,
    _reference_receipt,
    resolve_finding_identity,
)
from review_sensei.errors import ReviewInputError
from review_sensei.finding_lifecycle_store import _validate_accepted_history_metadata
from review_sensei.presentation import assign_finding_identifiers
from review_sensei.verifier import (
    _block_terminates,
    _collect_expression_branch_guards,
    _extract_is_zero_guards,
    _extract_lookup_false_guards,
    _extract_lookup_true_guards,
    _extract_non_zero_guards,
)

_INSTANCE = "a" * 16
_OTHER = "b" * 16
_CONCERN = "c" * 16
_SHA64 = "f" * 64
_SHA40 = "f" * 40


def _expr(source: str) -> ast.expr:
    parsed = ast.parse(source, mode="eval")
    assert isinstance(parsed.body, ast.expr)
    return parsed.body


class FindingIdentityResolutionTests(unittest.TestCase):
    def test_rejects_references_that_are_not_finding_ids(self) -> None:
        item = FindingIdentity(_INSTANCE)
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity("not-an-id", (item,))
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity(12, (item,))  # type: ignore[arg-type]

    def test_rejects_an_empty_inventory(self) -> None:
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity(_INSTANCE, ())

    def test_matches_a_displayed_identifier_and_a_fingerprint(self) -> None:
        item = FindingIdentity(_INSTANCE)
        displayed = assign_finding_identifiers((item.instance,))[item.instance]
        self.assertIs(resolve_finding_identity(displayed, (item,)), item)
        self.assertIs(resolve_finding_identity(_INSTANCE, (item,)), item)

    def test_rejects_optional_findings_for_both_identifier_forms(self) -> None:
        item = FindingIdentity(_INSTANCE, overridable=False)
        displayed = assign_finding_identifiers((item.instance,))[item.instance]
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity(displayed, (item,))
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity(_INSTANCE, (item,))

    def test_matches_one_concern_and_rejects_ambiguous_or_missing_ids(self) -> None:
        concern_owner = FindingIdentity(_INSTANCE, concern=_CONCERN)
        self.assertIs(
            resolve_finding_identity(_CONCERN, (concern_owner,)),
            concern_owner,
        )
        locked = FindingIdentity(_OTHER, concern=_CONCERN, overridable=False)
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity(_CONCERN, (locked,))
        shared = (
            FindingIdentity(_INSTANCE, concern=_CONCERN),
            FindingIdentity(_OTHER, concern=_CONCERN),
        )
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity(_CONCERN, shared)
        overlapped = (
            FindingIdentity(_INSTANCE),
            FindingIdentity(_OTHER, concern=_INSTANCE),
        )
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity(_INSTANCE, overlapped)
        with self.assertRaises(ReviewInputError):
            resolve_finding_identity(_OTHER, (concern_owner,))


class ReferenceReceiptTests(unittest.TestCase):
    def test_records_the_current_finding(self) -> None:
        item = FindingIdentity(_INSTANCE)
        found, receipt = _reference_receipt(_INSTANCE, (item,), ())
        self.assertIs(found, item)
        self.assertEqual(receipt.outcome, "recorded")
        self.assertEqual(receipt.fingerprint, _INSTANCE)

    def test_classifies_ambiguous_optional_and_unknown_references(self) -> None:
        shared = (
            FindingIdentity(_INSTANCE, concern=_CONCERN),
            FindingIdentity(_OTHER, concern=_CONCERN),
        )
        found, receipt = _reference_receipt(_CONCERN, shared, ())
        self.assertIsNone(found)
        self.assertEqual(receipt.outcome, "ambiguous")

        locked = FindingIdentity(_INSTANCE, overridable=False)
        found, receipt = _reference_receipt(_INSTANCE, (locked,), ())
        self.assertIsNone(found)
        self.assertEqual(receipt.outcome, "unknown")
        self.assertEqual(receipt.detail, "not a current required finding")

        current = FindingIdentity(_INSTANCE)
        earlier = FindingIdentity(_OTHER)
        found, receipt = _reference_receipt(
            _OTHER,
            (current,),
            (("abcdef0ffff", (earlier,)), ("short", ())),
        )
        self.assertIsNone(found)
        self.assertEqual(receipt.outcome, "earlier-head")
        self.assertEqual(receipt.detail, "abcdef0")

        found, receipt = _reference_receipt(_OTHER, (), ())
        self.assertEqual(receipt.detail, "needs the current review")
        found, receipt = _reference_receipt(_OTHER, (current,), ())
        self.assertEqual(receipt.detail, "does not match one current finding")


class LookupGuardTests(unittest.TestCase):
    def test_true_guards_cover_membership_length_and_names(self) -> None:
        self.assertIn(
            "mapping[key]",
            _extract_lookup_true_guards(_expr("key in mapping")),
        )
        combined = _extract_lookup_true_guards(
            _expr("key in mapping and len(items) > 1")
        )
        self.assertIn("mapping[key]", combined)
        self.assertIn("items[0]", _extract_lookup_true_guards(_expr("len(items) > 0")))
        self.assertIn("items[0]", _extract_lookup_true_guards(_expr("len(items) >= 1")))
        self.assertIn("items[0]", _extract_lookup_true_guards(_expr("len(items) != 0")))
        self.assertIn("items[0]", _extract_lookup_true_guards(_expr("0 < len(items)")))
        self.assertIn("items[0]", _extract_lookup_true_guards(_expr("len(items)")))
        self.assertIn("items[0]", _extract_lookup_true_guards(_expr("bool(items)")))
        self.assertIn("items[0]", _extract_lookup_true_guards(_expr("items")))
        self.assertIn("obj.attr[0]", _extract_lookup_true_guards(_expr("obj.attr")))
        self.assertIn("items[0][0]", _extract_lookup_true_guards(_expr("items[0]")))
        self.assertEqual(_extract_lookup_true_guards(_expr("a or b")), set())
        self.assertEqual(_extract_lookup_true_guards(_expr("a < b < c")), set())
        self.assertEqual(_extract_lookup_true_guards(_expr("len() > 0")), set())
        self.assertIn(
            "mapping[key]",
            _extract_lookup_true_guards(_expr("not (key not in mapping)")),
        )

    def test_false_guards_cover_exclusion_length_and_negation(self) -> None:
        self.assertIn(
            "mapping[key]",
            _extract_lookup_false_guards(_expr("key not in mapping")),
        )
        self.assertIn(
            "items[0]", _extract_lookup_false_guards(_expr("len(items) <= 0"))
        )
        self.assertIn("items[0]", _extract_lookup_false_guards(_expr("len(items) < 1")))
        self.assertIn(
            "items[0]", _extract_lookup_false_guards(_expr("len(items) == 0"))
        )
        self.assertIn(
            "items[0]", _extract_lookup_false_guards(_expr("0 >= len(items)"))
        )
        self.assertEqual(_extract_lookup_false_guards(_expr("a and b")), set())
        self.assertEqual(_extract_lookup_false_guards(_expr("a < b < c")), set())
        self.assertIn(
            "mapping[key]",
            _extract_lookup_false_guards(_expr("not (key in mapping)")),
        )

    def test_nonzero_guards_follow_comparisons_and_names(self) -> None:
        self.assertIn("count", _extract_non_zero_guards(_expr("count != 0")))
        self.assertIn("count", _extract_non_zero_guards(_expr("count > 0")))
        self.assertIn("count", _extract_non_zero_guards(_expr("0 < count")))
        self.assertIn("items", _extract_non_zero_guards(_expr("len(items)")))
        self.assertIn("len(items)", _extract_non_zero_guards(_expr("items")))
        self.assertIn("obj.attr", _extract_non_zero_guards(_expr("obj.attr")))
        self.assertIn(
            "count",
            _extract_non_zero_guards(_expr("ready and count != 0")),
        )
        self.assertEqual(_extract_non_zero_guards(_expr("a or b")), set())
        self.assertIn("count", _extract_non_zero_guards(_expr("not (count == 0)")))
        self.assertIn("count", _extract_is_zero_guards(_expr("count == 0")))
        self.assertIn("count", _extract_is_zero_guards(_expr("count <= 0")))
        self.assertIn("count", _extract_is_zero_guards(_expr("0 >= count")))
        self.assertIn("len(items)", _extract_is_zero_guards(_expr("len(items) == 0")))
        self.assertIn(
            "count",
            _extract_is_zero_guards(_expr("a or count == 0")),
        )
        self.assertEqual(_extract_is_zero_guards(_expr("a and b")), set())
        self.assertIn("count", _extract_is_zero_guards(_expr("not (count != 0)")))


class BranchGuardCollectionTests(unittest.TestCase):
    def test_collects_guards_through_common_statement_forms(self) -> None:
        source = """
if key in mapping and len(items) > 0:
    value = mapping[key]
    obj.attr = value
    items[0] = value
    (n := len(items))
    try:
        pass
    except Error as err:
        sink = err
    values = [item for item in items if item]
    pairs = {item: item for item in items if item}
    fn = lambda n, *rest, k=None, **kw: n
elif key not in mapping or len(items) <= 0:
    value = None
else:
    value = items[0] if key in mapping else items[-1]
label: int = len(items)
"""
        tree = ast.parse(source)
        out: dict[int, frozenset[str]] = {}
        result = _collect_expression_branch_guards(
            tree,
            frozenset(),
            pos_extractor=_extract_lookup_true_guards,
            neg_extractor=_extract_lookup_false_guards,
            out=out,
        )
        self.assertIsInstance(result, frozenset)
        self.assertTrue(any("mapping[key]" in guards for guards in out.values()))

        zero_out: dict[int, frozenset[str]] = {}
        zero_result = _collect_expression_branch_guards(
            ast.parse("if count != 0:\n    sink = count\n"),
            frozenset({"count"}),
            pos_extractor=_extract_non_zero_guards,
            neg_extractor=_extract_is_zero_guards,
            out=zero_out,
        )
        self.assertIn("count", zero_result)

    def test_block_termination_recognizes_exits(self) -> None:
        self.assertFalse(_block_terminates([]))
        self.assertFalse(_block_terminates(ast.parse("x = 1").body))
        self.assertTrue(_block_terminates(ast.parse("return 1").body))
        self.assertTrue(_block_terminates(ast.parse("raise Error").body))
        self.assertTrue(_block_terminates(ast.parse("continue").body))
        self.assertTrue(_block_terminates(ast.parse("break").body))
        self.assertTrue(
            _block_terminates(ast.parse("if a:\n return 1\nelse:\n raise Error").body)
        )
        self.assertFalse(_block_terminates(ast.parse("if a:\n return 1").body))


def _history_record(*, key: str, made_progress: bool) -> dict[str, object]:
    snapshot: dict[str, object] = {
        name: _SHA64
        for name in (
            "inventory_sha256",
            "unresolved_sha256",
            "enumerated_sha256",
            "reviewed_sha256",
            "uncertain_sha256",
            "pending_sha256",
            "receipts_sha256",
        )
    }
    snapshot.update(
        unresolved_count=0,
        reviewed_count=0,
        uncertain_count=0,
        pending_count=0,
        review_complete=False,
        enumeration_complete=False,
        fully_reviewed=False,
        unknown_trust_effect=False,
        base_sha=_SHA40,
        head_sha=_SHA40,
    )
    record: dict[str, object] = {
        "operation_key": key,
        "purpose": "command",
        "source": {
            "kind": "review_comment",
            "id": 7,
            "updated_at": "2026-01-01T00:00:00Z",
            "body_sha256": _SHA64,
        },
        "snapshot": snapshot,
        "made_progress": made_progress,
        "target_base_sha": _SHA40,
        "target_head_sha": _SHA40,
    }
    if not made_progress:
        record["disposition_entry"] = True
    return record


class AcceptedHistoryMetadataTests(unittest.TestCase):
    def test_accepts_a_closed_pair_and_an_unavailable_prior(self) -> None:
        binding = {"repository_id": 11, "pull_request": 22}
        document = {
            "schema_version": "accepted-semantic-history-v1",
            "repository_id": 11,
            "pull_request": 22,
            "streak": 1,
            "records": [
                _history_record(key="1" * 16, made_progress=True),
                _history_record(key="2" * 16, made_progress=False),
            ],
        }
        _validate_accepted_history_metadata(document, binding)
        _validate_accepted_history_metadata(
            {
                "schema_version": "accepted-semantic-history-v1",
                "qualification": "unavailable",
                "reason": "held",
                "prior": document,
            },
            binding,
        )
        with self.assertRaises(ReviewInputError):
            _validate_accepted_history_metadata({}, binding)
        with self.assertRaises(ReviewInputError):
            _validate_accepted_history_metadata(
                {
                    "schema_version": "accepted-semantic-history-v1",
                    "qualification": "unavailable",
                    "reason": "",
                },
                binding,
            )
        with self.assertRaises(ReviewInputError):
            _validate_accepted_history_metadata(
                {
                    "schema_version": "accepted-semantic-history-v1",
                    "qualification": "unavailable",
                    "reason": "held",
                    "prior": {
                        "schema_version": "accepted-semantic-history-v1",
                        "qualification": "unavailable",
                        "reason": "held",
                        "prior": document,
                    },
                },
                binding,
            )
