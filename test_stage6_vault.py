# -*- coding: utf-8 -*-
"""Stage-6 regression suite; no real documents, no network, no stored secrets."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pii_shield import Vault, mask_document, mask_text, unmask_document, unmask_text

PASSWORD = 'SYNTHETIC-TEST-ONLY-DO-NOT-USE-FOR-REAL-VAULTS'
SAMPLE = 'Иванов Иван Иванович, телефон +7 (916) 123-45-67.'


class Stage6VaultTests(unittest.TestCase):
    def test_01_no_password_refuses_without_creating_file(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / 'vault.json'
            with self.assertRaises(ValueError):
                mask_text(SAMPLE).vault.save(dest)
            self.assertFalse(dest.exists())

    def test_02_blank_password_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / 'vault.json'
            for pwd in ('', '   ', None):
                with self.assertRaises(ValueError):
                    mask_text(SAMPLE).vault.save(dest, passphrase=pwd)
            self.assertFalse(dest.exists())

    def test_03_encrypted_roundtrip_and_no_plaintext(self):
        r = mask_text(SAMPLE)
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / 'vault.json'
            r.vault.save(dest, passphrase=PASSWORD)
            content = dest.read_text(encoding='utf-8')
            data = json.loads(content)
            self.assertTrue(data['encrypted'])
            self.assertNotIn('data', data)
            self.assertNotIn('Иванов', content)
            loaded = Vault.load(dest, passphrase=PASSWORD)
            self.assertEqual(loaded.to_dict(), r.vault.to_dict())
            restored, unknown = unmask_text(r.text, loaded, mode='sequential')
            self.assertEqual(restored, SAMPLE)
            self.assertEqual(unknown, [])

    def test_04_wrong_password_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / 'vault.json'
            mask_text(SAMPLE).vault.save(dest, passphrase=PASSWORD)
            with self.assertRaises(ValueError):
                Vault.load(dest, passphrase='different-password')
            with self.assertRaises(ValueError):
                Vault.load(dest)

    def test_05_missing_password_does_not_truncate_existing_vault(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / 'vault.json'
            mask_text(SAMPLE).vault.save(dest, passphrase=PASSWORD)
            before = dest.read_bytes()
            with self.assertRaises(ValueError):
                mask_text('Петров Пётр Петрович').vault.save(dest)
            self.assertEqual(dest.read_bytes(), before)

    def test_06_old_plaintext_blocked_by_default(self):
        r = mask_text(SAMPLE)
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / 'vault.json'
            dest.write_text(json.dumps({'pii_shield': 2, 'encrypted': False,
                                        'data': r.vault.to_dict()}, ensure_ascii=False),
                            encoding='utf-8')
            with self.assertRaises(ValueError):
                Vault.load(dest)
            loaded = Vault.load(dest, allow_legacy_plaintext=True)
            self.assertEqual(loaded.to_dict(), r.vault.to_dict())
            loaded.save(Path(folder) / 'migrated.json', passphrase=PASSWORD)
            self.assertEqual(Vault.load(Path(folder) / 'migrated.json', PASSWORD).to_dict(),
                             r.vault.to_dict())

    def test_07_mask_document_requires_password_before_writes(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'input.txt'
            source.write_text(SAMPLE, encoding='utf-8')
            with self.assertRaises(ValueError):
                mask_document(source)
            self.assertFalse((Path(folder) / 'input.masked.txt').exists())
            self.assertFalse(Path(str(source) + '.vault.json').exists())
            with self.assertRaises(ValueError):
                mask_document(source, passphrase=PASSWORD, vault_path=False)

    def test_08_complete_file_cycle_encrypted(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'source.txt'
            source.write_text(SAMPLE, encoding='utf-8')
            report = mask_document(source, passphrase=PASSWORD)
            self.assertTrue(report.clean, report.residual)
            self.assertTrue(report.vault_path.is_file())
            self.assertTrue(json.loads(report.vault_path.read_text(encoding='utf-8'))['encrypted'])
            result, unknown = unmask_document(report.masked_path, report.vault_path,
                                              passphrase=PASSWORD)
            self.assertFalse(unknown)
            self.assertEqual(result.read_text(encoding='utf-8'), SAMPLE)

    def test_09_answer_recovery_canonical_with_encrypted_vault(self):
        with tempfile.TemporaryDirectory() as folder:
            vault = mask_text('Петров Пётр Петрович').vault
            path = Path(folder) / 'vault.json'
            vault.save(path, passphrase=PASSWORD)
            recovered, unknown = unmask_text('Ответственный: #PERSON_1#.',
                                             Vault.load(path, PASSWORD), 'canonical')
            self.assertEqual(recovered, 'Ответственный: Петров Пётр Петрович.')
            self.assertEqual(unknown, [])

    def test_10_mcp_rejects_when_secret_absent(self):
        import mcp_server
        with patch.dict(os.environ, {'DOCS_MASKED_VAULT_PASSPHRASE': ''}):
            with self.assertRaises(ValueError):
                mcp_server.t_mask_text({'text': SAMPLE})

    def test_11_mcp_encrypted_text_vault_roundtrip(self):
        import mcp_server
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(mcp_server, 'VAULT_DIR', Path(folder)):
                with patch.dict(os.environ, {'DOCS_MASKED_VAULT_PASSPHRASE': PASSWORD}):
                    masked = mcp_server.t_mask_text({'text': SAMPLE})
                    self.assertTrue(masked['safe_to_send'])
                    filename = Path(folder) / (masked['vault_id'] + '.json')
                    self.assertTrue(json.loads(filename.read_text(encoding='utf-8'))['encrypted'])
                    restored = mcp_server.t_unmask_text({'text': masked['masked_text'],
                                                         'vault_id': masked['vault_id'],
                                                         'mode': 'sequential'})
                    self.assertEqual(restored['text'], SAMPLE)
                    self.assertEqual(restored['unknown_tags'], [])

    def test_12_mcp_document_cycle_encrypted(self):
        import mcp_server
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'source.txt'
            source.write_text(SAMPLE, encoding='utf-8')
            with patch.dict(os.environ, {'DOCS_MASKED_VAULT_PASSPHRASE': PASSWORD}):
                result = mcp_server.t_mask_document({'path': str(source)})
                self.assertTrue(result['safe_to_send'])
                self.assertTrue(json.loads(Path(result['vault_path']).read_text(encoding='utf-8'))['encrypted'])
                restored = mcp_server.t_unmask_document({'path': result['masked_path'],
                                                          'vault_path': result['vault_path']})
                self.assertEqual(Path(restored['restored_path']).read_text(encoding='utf-8'), SAMPLE)
                self.assertFalse(restored['unknown_tags'])

    def test_13_org_identity_and_person_unchanged(self):
        result = mask_text('ООО «Ромашка» и общество с ограниченной ответственностью «Ромашка»')
        self.assertEqual(result.text.count('#ORG_1#'), 2)
        person = mask_text('Ласточке Алексей Николаевич. Ласточка Алексей Николаевич.')
        self.assertEqual(person.vault.canonical_of('PERSON', 1),
                         'Ласточка Алексей Николаевич')

    def test_14_save_must_not_overwrite_when_encryption_fails(self):
        from unittest.mock import patch as mocked
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / 'vault.json'
            mask_text(SAMPLE).vault.save(dest, passphrase=PASSWORD)
            original = dest.read_bytes()
            with mocked('pii_shield.vault._encrypt', side_effect=RuntimeError('artificial failure')):
                with self.assertRaises(RuntimeError):
                    mask_text('Петров Пётр Петрович').vault.save(dest, passphrase=PASSWORD)
            self.assertEqual(dest.read_bytes(), original)


if __name__ == '__main__':
    unittest.main(verbosity=2)
