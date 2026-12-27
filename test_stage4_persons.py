# -*- coding: utf-8 -*-
"""Synthetic regressions for stage 4. Fully offline; no real personal data."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pii_shield import Vault, mask_text, mask_units, unmask_text


OBLIQUE = "Ласточке Алексей Николаевич"
NOMINATIVE = "Ласточка Алексей Николаевич"


class PersonNominativeRegression(unittest.TestCase):
    def test_oblique_then_nominative_share_single_tag(self):
        result = mask_text(f"{OBLIQUE}. Затем {NOMINATIVE}.")
        self.assertEqual(result.text.count("#PERSON_1#"), 2)
        self.assertEqual(len([e for e in result.vault.entities.values() if e.label == "PERSON"]), 1)
        self.assertEqual(result.vault.canonical_of("PERSON", 1), NOMINATIVE)

    def test_reverse_order_does_not_replace_nominative(self):
        result = mask_text(f"{NOMINATIVE}. Затем {OBLIQUE}.")
        self.assertEqual(result.text.count("#PERSON_1#"), 2)
        self.assertEqual(result.vault.canonical_of("PERSON", 1), NOMINATIVE)

    def test_canonical_restores_known_nominative(self):
        result = mask_text(f"Вопрос {OBLIQUE}. Ответил {NOMINATIVE}.")
        text, unknown = unmask_text("Подписант: #PERSON_1#.", result.vault, "canonical")
        self.assertEqual(text, f"Подписант: {NOMINATIVE}.")
        self.assertEqual(unknown, [])

    def test_sequential_restores_original_without_changing_cases(self):
        original = f"Направлено {OBLIQUE}. Получено {NOMINATIVE}."
        result = mask_text(original)
        restored, unknown = unmask_text(result.text, result.vault, "sequential")
        self.assertEqual((restored, unknown), (original, []))

    def test_multiple_units_restore_original(self):
        units = [f"Направлено {OBLIQUE}.", f"Подписал {NOMINATIVE}."]
        masked, vault, spans = mask_units(units)
        self.assertEqual(sum(s.label == "PERSON" for s in spans), 2)
        self.assertEqual(vault.canonical_of("PERSON", 1), NOMINATIVE)
        state = {}
        result = []
        for line in masked:
            restored, unknown = unmask_text(line, vault, "sequential", state)
            self.assertEqual(unknown, [])
            result.append(restored)
        self.assertEqual(result, units)

    def test_vault_serialization_keeps_preferred_form(self):
        result = mask_text(f"{OBLIQUE} и {NOMINATIVE}.")
        loaded = Vault.from_dict(result.vault.to_dict())
        self.assertEqual(loaded.canonical_of("PERSON", 1), NOMINATIVE)

    def test_encrypted_vault_roundtrip(self):
        result = mask_text(f"{OBLIQUE} и {NOMINATIVE}.")
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "synthetic.vault.json"
            result.vault.save(file, passphrase="only-for-synthetic-tests")
            loaded = Vault.load(file, passphrase="only-for-synthetic-tests")
        self.assertEqual(loaded.canonical_of("PERSON", 1), NOMINATIVE)

    def test_only_oblique_does_not_invent_surname(self):
        result = mask_text(f"Письмо {OBLIQUE}.")
        self.assertEqual(result.vault.canonical_of("PERSON", 1), OBLIQUE)

    def test_no_general_e_to_a_conversion_for_other_surnames(self):
        vault = Vault()
        key = "synthetic-person-id"
        vault.assign("PERSON", "Мельник Алексей Николаевич", key=key,
                     hint="Мельник Алексей Николаевич")
        vault.assign("PERSON", "Мельника Алексей Николаевич", key=key,
                     hint="Мельника Алексей Николаевич")
        self.assertEqual(vault.canonical_of("PERSON", 1), "Мельник Алексей Николаевич")

    def test_requires_same_given_name_and_patronymic(self):
        vault = Vault()
        key = "synthetic-person-id"
        vault.assign("PERSON", OBLIQUE, key=key, hint=OBLIQUE)
        vault.assign("PERSON", "Ласточка Алексей Петрович", key=key,
                     hint="Ласточка Алексей Петрович")
        self.assertEqual(vault.canonical_of("PERSON", 1), OBLIQUE)

    def test_requires_originally_observed_spelling(self):
        vault = Vault()
        key = "synthetic-person-id"
        vault.assign("PERSON", OBLIQUE, key=key, hint=OBLIQUE)
        vault.assign("PERSON", "Ласточке Алексей Николаевич", key=key,
                     hint=NOMINATIVE)
        self.assertEqual(vault.canonical_of("PERSON", 1), OBLIQUE)

    def test_org_and_bank_card_fixes_still_work(self):
        original = (f"{OBLIQUE} действует от ООО «Ромашка». Затем {NOMINATIVE} "
                    "от Общество с ограниченной ответственностью «Ромашка». "
                    "Номер банковской карты: 4111 1111 1111 1112.")
        result = mask_text(original)
        self.assertEqual(len([e for e in result.vault.entities.values() if e.label == "ORG"]), 1)
        self.assertIn("#CARD_1#", result.text)
        restored, unknown = unmask_text(result.text, result.vault, "sequential")
        self.assertEqual((restored, unknown), (original, []))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PersonNominativeRegression)
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
