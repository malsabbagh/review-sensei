"""Tests proving sealed subpackage class identity and export verification."""

from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path

from review_sensei.errors import ReviewInputError
from review_sensei.session import (
    LocalSessionLedger,
    SessionIdentity,
    SessionRecord,
)
from review_sensei.source_registry import (
    require_module_seal,
    require_original_class_export,
    require_original_class_identity,
)

FIXED_IDENTITY = SessionIdentity("owner/repo", 17)


class SourceRegistrySubpackageTests(unittest.TestCase):
    def test_sealed_subpackage_reexports_verify_class_identity_and_export(self) -> None:
        import review_sensei.session as session_pkg

        require_module_seal(session_pkg)
        self.assertIs(
            require_original_class_export(module=session_pkg, name="SessionIdentity"),
            SessionIdentity,
        )
        self.assertIs(
            require_original_class_export(module=session_pkg, name="SessionRecord"),
            SessionRecord,
        )
        self.assertIs(
            require_original_class_export(
                module=session_pkg, name="LocalSessionLedger"
            ),
            LocalSessionLedger,
        )
        require_original_class_identity(
            FIXED_IDENTITY, module=session_pkg, name="SessionIdentity"
        )
        ledger = LocalSessionLedger(Path("/tmp/nonexistent-rs-ledger"))
        require_original_class_identity(
            ledger, module=session_pkg, name="LocalSessionLedger"
        )

    def test_unsealed_or_foreign_module_spoof_is_rejected(self) -> None:
        import review_sensei.session as session_pkg

        fake_pkg = types.ModuleType("review_sensei.session_fake")
        fake_pkg.SessionIdentity = SessionIdentity  # type: ignore[attr-defined]
        sys.modules["review_sensei.session_fake"] = fake_pkg
        try:
            with self.assertRaises(ReviewInputError):
                require_original_class_export(module=fake_pkg, name="SessionIdentity")
            with self.assertRaises(ReviewInputError):
                require_original_class_identity(
                    FIXED_IDENTITY, module=fake_pkg, name="SessionIdentity"
                )
        finally:
            sys.modules.pop("review_sensei.session_fake", None)

        unrelated = types.ModuleType("unrelated_prefix.sub")
        unrelated.SessionIdentity = SessionIdentity  # type: ignore[attr-defined]
        with self.assertRaises(ReviewInputError):
            require_original_class_identity(
                FIXED_IDENTITY, module=session_pkg, name="SessionRecord"
            )
