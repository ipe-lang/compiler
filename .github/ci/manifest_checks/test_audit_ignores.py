"""Refusal proofs for `manifest_checks.audit_ignores`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import audit_ignores
from manifest_checks.testkit import _write


class TestAuditIgnoresEqual(unittest.TestCase):
    """Check 29: .cargo/audit.toml ignores deny.toml's RUSTSEC ids plus the
    lockfile-only ones, each lockfile-only id's package still locked."""

    def errors(
        self,
        deny: str,
        audit: str,
        lockfile_only: dict[str, str] | None = None,
        lock: str | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            _write(os.path.join(repo, "deny.toml"), deny)
            _write(os.path.join(repo, ".cargo", "audit.toml"), audit)
            if lock is not None:
                _write(os.path.join(repo, "Cargo.lock"), lock)
            errors: list[str] = []
            audit_ignores.check_audit_ignores_equal(
                errors, root=os.path.join(repo, ".github"), lockfile_only=lockfile_only or {}
            )
            return errors

    @staticmethod
    def ignores(*entries: str) -> str:
        return "[advisories]\nignore = [\n" + "".join(f"    {e},\n" for e in entries) + "]\n"

    def assertRefused(
        self,
        deny: str,
        audit: str,
        needle: str,
        lockfile_only: dict[str, str] | None = None,
        lock: str | None = None,
    ) -> None:
        errors = self.errors(deny, audit, lockfile_only, lock)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    _LOCK = 'version = 4\n\n[[package]]\nname = "rkyv"\nversion = "0.7.46"\n'
    _ONLY = {"RUSTSEC-2026-0235": "rkyv"}

    def test_lockfile_only_id_in_audit_alone_passes(self) -> None:
        deny = self.ignores('"RUSTSEC-2023-0071"')
        audit = self.ignores('"RUSTSEC-2023-0071"', '"RUSTSEC-2026-0235"')
        self.assertEqual(self.errors(deny, audit, self._ONLY, self._LOCK), [])

    def test_lockfile_only_id_missing_from_audit_refused(self) -> None:
        deny = self.ignores('"RUSTSEC-2023-0071"')
        self.assertRefused(
            deny, deny, ".cargo/audit.toml does not ignore ['RUSTSEC-2026-0235']", self._ONLY, self._LOCK
        )

    def test_lockfile_only_id_also_in_deny_refused(self) -> None:
        both = self.ignores('"RUSTSEC-2026-0235"')
        self.assertRefused(both, both, "never both", self._ONLY, self._LOCK)

    def test_lockfile_only_id_whose_package_left_the_lock_refused(self) -> None:
        audit = self.ignores('"RUSTSEC-2026-0235"')
        lock = 'version = 4\n\n[[package]]\nname = "rust_decimal"\nversion = "1.42.1"\n'
        self.assertRefused(self.ignores(), audit, "names `rkyv`, which Cargo.lock no longer records", self._ONLY, lock)

    def test_lockfile_only_with_unreadable_lock_refused(self) -> None:
        audit = self.ignores('"RUSTSEC-2026-0235"')
        self.assertRefused(self.ignores(), audit, "Cargo.lock is missing", self._ONLY, None)
        self.assertRefused(self.ignores(), audit, "Cargo.lock is unreadable", self._ONLY, "[[package\n")
        self.assertRefused(self.ignores(), audit, "no `[[package]]` list", self._ONLY, "version = 4\n")

    def test_lockfile_only_key_not_a_rustsec_id_refused(self) -> None:
        audit = self.ignores('"RUSTSEC-2026-0235"')
        only = {"RUSTSEC-2026-0235": "rkyv", "GHSA-xxxx": "rkyv"}
        self.assertRefused(self.ignores(), audit, "lockfile-only id 'GHSA-xxxx' is not a RUSTSEC id", only, self._LOCK)

    def test_repo_lockfile_only_ids_stay_out_of_deny(self) -> None:
        """The repo's lockfile-only set is disjoint from deny.toml and live."""
        self.assertTrue(audit_ignores.AUDIT_LOCKFILE_ONLY_IGNORES)
        errors: list[str] = []
        audit_ignores.check_audit_ignores_equal(errors, lockfile_only=dict(audit_ignores.AUDIT_LOCKFILE_ONLY_IGNORES))
        self.assertEqual(errors, [])

    def test_equal_sets_pass(self) -> None:
        a, b = '"RUSTSEC-2023-0071"', '"RUSTSEC-2026-0543"'
        self.assertEqual(self.errors(self.ignores(a, b), self.ignores(b, a)), [])

    def test_table_form_counts_as_its_id(self) -> None:
        deny = self.ignores('{ id = "RUSTSEC-2023-0071", reason = "no fix" }')
        self.assertEqual(self.errors(deny, self.ignores('"RUSTSEC-2023-0071"')), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        audit_ignores.check_audit_ignores_equal(errors)
        self.assertEqual(errors, [])

    def test_id_only_in_deny_refused(self) -> None:
        deny = self.ignores('"RUSTSEC-2023-0071"', '"RUSTSEC-2025-0141"')
        self.assertRefused(
            deny, self.ignores('"RUSTSEC-2023-0071"'), ".cargo/audit.toml does not ignore ['RUSTSEC-2025-0141']"
        )

    def test_id_only_in_audit_refused(self) -> None:
        audit = self.ignores('"RUSTSEC-2023-0071"', '"RUSTSEC-2026-0459"')
        self.assertRefused(
            self.ignores('"RUSTSEC-2023-0071"'), audit, ".cargo/audit.toml ignores ['RUSTSEC-2026-0459']"
        )

    def test_unparseable_entry_refused_never_skipped(self) -> None:
        for entry in ('"GHSA-xxxx-yyyy-zzzz"', '"RUSTSEC-23-71"', "{ reason = \"no id\" }", "7"):
            with self.subTest(entry=entry):
                self.assertRefused(
                    self.ignores(entry), self.ignores(), "is not a RUSTSEC id"
                )
                self.assertRefused(
                    self.ignores(), self.ignores(entry), "is not a RUSTSEC id"
                )

    def test_non_list_ignore_refused(self) -> None:
        self.assertRefused('[advisories]\nignore = "RUSTSEC-2023-0071"\n', self.ignores(), "must be a list")

    def test_unreadable_side_refused(self) -> None:
        self.assertRefused("[advisories\n", self.ignores(), "deny.toml is unreadable")
