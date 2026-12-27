# -*- coding: utf-8 -*-
"""Synthetic, offline regressions for Stage 5 license-reference changes."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pii_shield import Vault, mask_text, mask_units, unmask_text, verify


class LicenseReferenceRegression(unittest.TestCase):
    def test_synthetic_cyrillic_license_masked_entirely(self):
        src = "Номер лицензии: АБ-12345/2024."
        result = mask_text(src)
        self.assertIn("#LICENSE_1#", result.text)
        self.assertNotIn("12345", result.text)
        self.assertNotIn("2024", result.text)
        self.assertFalse(verify(result.text))

    def test_license_number_marked_by_number_sign(self):
        number = "ЛО-00-00-000001"
        src = f"Лицензия № {number} выдана организации."
        result = mask_text(src)
        self.assertIn("#LICENSE_1#", result.text)
        self.assertNotIn(number, result.text)
        self.assertNotIn(number.rsplit("-", 1)[-1], result.text)
        self.assertEqual(result.text, src.replace(number, "#LICENSE_1#"))
        self.assertFalse(verify(result.text))

    def test_masked_license_does_not_flag_following_words(self):
        for ending in ("выдана организации", "действительна", "зарегистрирована"):
            with self.subTest(ending=ending):
                src = f"Лицензия № ЛО-00-00-000001 {ending}."
                masked = mask_text(src)
                self.assertIn("#LICENSE_1#", masked.text)
                self.assertFalse(verify(masked.text), masked.text)

    def test_guard_still_flags_unknown_license_in_another_field(self):
        text = "Лицензия № #LICENSE_1#. Номер лицензии: XY%12345."
        findings = verify(text)
        self.assertTrue(any("license-like" in f.kind for f in findings), findings)

    def test_numeric_license_with_explicit_label(self):
        result = mask_text("номер лицензии: 123456789")
        self.assertIn("#LICENSE_1#", result.text)

    def test_english_license_number(self):
        result = mask_text("License No. AB-12345/2024")
        self.assertIn("#LICENSE_1#", result.text)
        self.assertFalse(verify(result.text))

    def test_no_license_context_preserves_document_identifier(self):
        src = "Номер договора: АБ-12345/2024."
        result = mask_text(src)
        self.assertNotIn("#LICENSE_", result.text)
        self.assertEqual(result.text, src)

    def test_plain_year_and_calendar_date_unchanged(self):
        src = "Лицензия действует до 01.02.2024; документ от 01.02.2024."
        result = mask_text(src)
        self.assertEqual(result.text, src)
        self.assertFalse(verify(result.text))

    def test_unknown_labelled_format_requires_review(self):
        src = "Номер лицензии: XY%12345."
        result = mask_text(src)
        findings = verify(result.text)
        self.assertTrue(any("license-like" in f.kind for f in findings), findings)

    def test_no_unknown_license_guard_after_masking(self):
        src = "Номер лицензии: АБ-12345/2024."
        masked = mask_text(src)
        self.assertFalse(verify(masked.text))

    def test_exact_sequential_restore(self):
        src = "Лицензия № ЛО-00-00-000001. Номер лицензии: АБ-12345/2024."
        result = mask_text(src)
        restored, unknown = unmask_text(result.text, result.vault, "sequential")
        self.assertEqual((restored, unknown), (src, []))

    def test_cross_unit_roundtrip_and_same_tag(self):
        units = ["Номер лицензии: АБ-12345/2024.", "Лицензия № АБ-12345/2024."]
        masked, vault, spans = mask_units(units)
        self.assertEqual(sum(s.label == "LICENSE" for s in spans), 2)
        self.assertEqual(masked[0].count("#LICENSE_1#"), 1)
        self.assertEqual(masked[1].count("#LICENSE_1#"), 1)
        state = {}
        recovered = []
        for unit in masked:
            value, unknown = unmask_text(unit, vault, "sequential", state=state)
            self.assertEqual(unknown, [])
            recovered.append(value)
        self.assertEqual(recovered, units)

    def test_encrypted_vault_roundtrip(self):
        r = mask_text("Номер лицензии: АБ-12345/2024.")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "synthetic.vault.json"
            r.vault.save(path, passphrase="synthetic-only-test-passphrase")
            self.assertNotIn("АБ-12345/2024", path.read_text(encoding="utf-8"))
            restored = Vault.load(path, passphrase="synthetic-only-test-passphrase")
            value, unknown = unmask_text(r.text, restored, "sequential")
            self.assertEqual((value, unknown), ("Номер лицензии: АБ-12345/2024.", []))

    def test_no_partial_license_match_when_trailing_suffix(self):
        src = "Номер лицензии: АБ-12345/2024-SUFFIX."
        result = mask_text(src)
        self.assertEqual(result.text, src)
        self.assertTrue(any("license-like" in f.kind for f in verify(result.text)))

    def test_existing_card_and_org_and_person_patches(self):
        src = ("Номер лицензии: АБ-12345/2024; номер банковской карты: 4111 1111 1111 1112. "
               "ООО «Ромашка» и Общество с ограниченной ответственностью «Ромашка». "
               "Ласточке Алексей Николаевич. Ласточка Алексей Николаевич.")
        result = mask_text(src)
        self.assertIn("#LICENSE_1#", result.text)
        self.assertIn("#CARD_1#", result.text)
        self.assertEqual(len([x for x in result.vault.entities.values() if x.label == "ORG"]), 1)
        self.assertEqual(result.vault.canonical_of("PERSON", 1), "Ласточка Алексей Николаевич")
        back, unknown = unmask_text(result.text, result.vault, "sequential")
        self.assertEqual((back, unknown), (src, []))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LicenseReferenceRegression)
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
