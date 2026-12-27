# -*- coding: utf-8 -*-
"""Stage 3 regression checks: synthetic organization names only, offline."""
from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from pii_shield import Vault, mask_text, mask_units, unmask_text, verify


class OrganizationIdentityTests(unittest.TestCase):
    def test_abbreviated_and_full_llc_share_one_tag(self):
        text = 'ООО «Ромашка» и Общество с ограниченной ответственностью «Ромашка».'
        result = mask_text(text)
        tags = re.findall(r'#ORG_\d+#', result.text)
        self.assertEqual(tags, ['#ORG_1#', '#ORG_1#'])
        self.assertEqual(len([e for e in result.vault.entities.values() if e.label == 'ORG']), 1)
        restored, unknown = unmask_text(result.text, result.vault, mode='sequential')
        self.assertEqual((restored, unknown), (text, []))

    def test_case_and_quotes_variants_share_key(self):
        v = Vault()
        first = v.assign('ORG', 'ООО «Северный ветер»')
        other = v.assign('ORG', 'ооо "северный   ветер"')
        self.assertEqual(first, other)
        self.assertEqual(len(v.entities), 1)

    def test_public_company_full_form_matches_paо(self):
        v = Vault()
        self.assertEqual(v.assign('ORG', 'ПАО «Норд»'),
                         v.assign('ORG', 'Публичное акционерное общество «НОРД»'))

    def test_different_names_not_merged(self):
        v = Vault()
        self.assertNotEqual(v.assign('ORG', 'ООО «Ромашка»'),
                            v.assign('ORG', 'ООО «Ромашка Плюс»'))
        self.assertEqual(len(v.entities), 2)

    def test_different_legal_forms_not_merged(self):
        v = Vault()
        self.assertNotEqual(v.assign('ORG', 'ООО «Норд»'), v.assign('ORG', 'АО «Норд»'))
        self.assertNotEqual(v.assign('ORG', 'ПАО «Норд»'), v.assign('ORG', 'АО «Норд»'))
        self.assertEqual(len(v.entities), 3)

    def test_unsupported_long_form_is_not_fuzzily_merged(self):
        v = Vault()
        self.assertNotEqual(v.assign('ORG', 'Федеральное учреждение «Ромашка»'),
                            v.assign('ORG', 'ООО «Ромашка»'))

    def test_index_rebuilt_after_plain_vault_deserialization(self):
        v = Vault()
        v.assign('ORG', 'ООО «Ромашка»')
        loaded = Vault.from_dict(v.to_dict())
        new_tag = loaded.assign('ORG', 'Общество с ограниченной ответственностью «Ромашка»')
        self.assertEqual(new_tag, v.rendered('ORG_1'))
        self.assertEqual(len(loaded.entities), 1)

    def test_encrypted_vault_reload_maintains_identity(self):
        v = Vault()
        short = v.assign('ORG', 'ООО «Ромашка»')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'test.vault.json'
            v.save(path, passphrase='synthetic-test-only')
            serialized = json.loads(path.read_text(encoding='utf-8'))
            self.assertTrue(serialized.get('encrypted'))
            loaded = Vault.load(path, passphrase='synthetic-test-only')
        self.assertEqual(loaded.assign('ORG', 'Общество с ограниченной ответственностью «Ромашка»'), short)
        self.assertEqual(len(loaded.entities), 1)

    def test_roundtrip_across_units(self):
        units = ['Поставщик: ООО «Ромашка».',
                 'Контрагент: Общество с ограниченной ответственностью «Ромашка».']
        masked, vault, spans = mask_units(units)
        self.assertEqual(len([s for s in spans if s.label == 'ORG']), 2)
        self.assertTrue(all('#ORG_1#' in x for x in masked))
        state = {}
        restored = []
        for unit in masked:
            text, unknown = unmask_text(unit, vault, 'sequential', state=state)
            self.assertEqual(unknown, [])
            restored.append(text)
        self.assertEqual(restored, units)
        self.assertTrue(all(not verify(m) for m in masked))

    def test_person_and_card_not_changed(self):
        source = 'Иванов Иван Иванович из ООО «Ромашка»: карта 4111 1111 1111 1112.'
        result = mask_text(source)
        self.assertTrue({'PERSON', 'ORG', 'CARD'} <= {s.label for s in result.spans})
        restored, unknown = unmask_text(result.text, result.vault, 'sequential')
        self.assertEqual((restored, unknown), (source, []))


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OrganizationIdentityTests)
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
