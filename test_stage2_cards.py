# -*- coding: utf-8 -*-
"""Regression tests: synthetic data only, no network, no files with PII."""
from __future__ import annotations

import sys
import unittest

from pii_shield import mask_text, unmask_text, mask_units, verify, assert_clean, LeakGuardError


class CardPatchTests(unittest.TestCase):
    def test_valid_luhn_works_as_before(self):
        src = "Карта 4111 1111 1111 1111."
        result = mask_text(src)
        self.assertIn("CARD", [s.label for s in result.spans])
        self.assertNotIn("4111 1111", result.text)
        back, unknown = unmask_text(result.text, result.vault, "sequential")
        self.assertEqual((back, unknown), (src, []))

    def test_invalid_luhn_with_russian_card_context_is_masked(self):
        src = "Номер банковской карты: 4111 1111 1111 1112."
        result = mask_text(src)
        self.assertEqual([s.label for s in result.spans], ["CARD"])
        self.assertNotIn("4111 1111", result.text)
        self.assertEqual(verify(result.text), [])
        back, unknown = unmask_text(result.text, result.vault, "sequential")
        self.assertEqual((back, unknown), (src, []))

    def test_invalid_luhn_with_english_card_context_is_masked(self):
        src = "Card number: 4111-1111-1111-1112."
        result = mask_text(src)
        self.assertIn("CARD", [s.label for s in result.spans])
        back, unknown = unmask_text(result.text, result.vault, "sequential")
        self.assertEqual((back, unknown), (src, []))

    def test_unknown_formatted_16_digit_number_requires_review(self):
        src = "Код: 4111 1111 1111 1112."
        result = mask_text(src)
        self.assertNotIn("CARD", [s.label for s in result.spans])
        findings = verify(result.text)
        self.assertIn("paranoid:card-like", [f.kind for f in findings])
        with self.assertRaises(LeakGuardError):
            assert_clean(result.text)

    def test_plain_dates_and_small_numbers_unchanged(self):
        src = "Договор от 01.02.2024, номер 1234-5678, сумма 100 рублей."
        result = mask_text(src)
        self.assertEqual(result.text, src)
        self.assertEqual(verify(result.text), [])

    def test_bank_account_not_misclassified_as_card(self):
        src = "Расчётный счёт 12345678901234567890."
        result = mask_text(src)
        self.assertNotIn("CARD", [s.label for s in result.spans])
        self.assertIn("ACCOUNT", [s.label for s in result.spans])

    def test_multiple_units_roundtrip_exact(self):
        units = ["Карта 4111 1111 1111 1112", "Номер карты: 4111 1111 1111 1112"]
        masked, vault, _ = mask_units(units)
        state = {}
        restored = [unmask_text(u, vault, "sequential", state=state)[0] for u in masked]
        self.assertEqual(restored, units)
        self.assertTrue(all(not verify(u) for u in masked))

    def test_reject_partial_match_of_twenty_digit_grouped_number(self):
        from pii_shield.detectors import d_card
        src = "Карта 1111 2222 3333 4444 5555"
        self.assertEqual(list(d_card(src)), [])
        self.assertNotIn("paranoid:card-like", [x.kind for x in verify(src)])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CardPatchTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
