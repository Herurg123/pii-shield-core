# -*- coding: utf-8 -*-
"""Synthetic-only regression suite for Stage 16 recovery and export transaction.

All created files live in TemporaryDirectory. No credentials, network or
original client documents are accessed. This suite intentionally patches only
local process functions to simulate filesystem failures.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pii_shield import mask_document, unmask_document
from pii_shield.masker import unmask_text
from pii_shield.vault import Vault
from pii_shield.tags import TAG_RE, find_tags

PASSWORD = 'STAGE16-SYNTHETIC-TEST-ONLY'


class Stage16Regressions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='stage16_synthetic_')
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.src = self.dir / 'source.txt'
        self.out = self.dir / 'masked.txt'
        self.vault = self.dir / 'vault.json'
        self.src.write_text('Контакт: stage16.test@example.invalid.', encoding='utf-8')

    def test_01_seven_digits_unknown_is_detected(self):
        vault = Vault()
        text, unknown = unmask_text('#PERSON_9999999#', vault)
        self.assertIn('PERSON_9999999', unknown)
        self.assertEqual(text, '#PERSON_9999999#')

    def test_02_seven_digits_block_restore_before_file(self):
        self.src.write_text('#PERSON_9999999#', encoding='utf-8')
        Vault().save(self.vault, PASSWORD)
        with self.assertRaises(ValueError):
            unmask_document(self.src, self.vault, out=self.out, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())

    def test_03_seven_digits_do_not_overwrite_existing_output(self):
        self.src.write_text('#PERSON_9999999#', encoding='utf-8')
        self.out.write_bytes(b'existing restored output')
        Vault().save(self.vault, PASSWORD)
        with self.assertRaises(ValueError):
            unmask_document(self.src, self.vault, out=self.out, passphrase=PASSWORD)
        self.assertEqual(self.out.read_bytes(), b'existing restored output')

    def test_04_long_unknown_is_blocked(self):
        self.src.write_text('#PERSON_' + '9' * 80 + '#', encoding='utf-8')
        Vault().save(self.vault, PASSWORD)
        with self.assertRaises(ValueError):
            unmask_document(self.src, self.vault, out=self.out, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())

    def test_05_decorated_unknown_is_blocked(self):
        self.src.write_text('**person_9999999**', encoding='utf-8')
        Vault().save(self.vault, PASSWORD)
        with self.assertRaises(ValueError):
            unmask_document(self.src, self.vault, out=self.out, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())

    def test_06_bracket_unknown_is_blocked(self):
        self.src.write_text('[[EMAIL_1234567]]', encoding='utf-8')
        Vault().save(self.vault, PASSWORD)
        with self.assertRaises(ValueError):
            unmask_document(self.src, self.vault, out=self.out, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())

    def test_07_angle_unknown_is_blocked(self):
        self.src.write_text('<ORG_1234567>', encoding='utf-8')
        Vault().save(self.vault, PASSWORD)
        with self.assertRaises(ValueError):
            unmask_document(self.src, self.vault, out=self.out, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())

    def test_08_ordinary_tag_still_matches_and_restores(self):
        obj = Vault()
        obj.assign('EMAIL', 'test@example.invalid')
        self.assertEqual(unmask_text('#EMAIL_1#', obj)[0], 'test@example.invalid')
        self.assertEqual(len(list(find_tags('before #EMAIL_1# after'))), 1)

    def test_09_vault_destination_is_directory_no_export(self):
        self.vault.mkdir()
        with self.assertRaises((ValueError, OSError)):
            mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())

    def test_10_existing_export_unchanged_if_vault_is_directory(self):
        self.out.write_bytes(b'PREEXISTING FILE - MUST NOT CHANGE')
        self.vault.mkdir()
        with self.assertRaises((ValueError, OSError)):
            mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertEqual(self.out.read_bytes(), b'PREEXISTING FILE - MUST NOT CHANGE')

    def test_11_vault_save_error_no_export(self):
        with patch.object(Vault, 'save', side_effect=OSError('injected vault failure')):
            with self.assertRaises(OSError):
                mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.vault.exists())

    def test_12_vault_save_error_existing_destinations_unchanged(self):
        self.out.write_bytes(b'EXISTING-OUTPUT')
        self.vault.write_bytes(b'EXISTING-ENCRYPTED-VAULT')
        with patch.object(Vault, 'save', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertEqual(self.out.read_bytes(), b'EXISTING-OUTPUT')
        self.assertEqual(self.vault.read_bytes(), b'EXISTING-ENCRYPTED-VAULT')

    def test_13_export_error_before_vault_unchanged(self):
        from pii_shield.documents import PlainTextAdapter
        self.vault.write_bytes(b'PRIOR-VAULT')
        with patch.object(PlainTextAdapter, 'write_units', side_effect=OSError('injected export failure')):
            with self.assertRaises(OSError):
                mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())
        self.assertEqual(self.vault.read_bytes(), b'PRIOR-VAULT')

    def test_14_publish_failure_reverts_new_vault(self):
        original_replace = os.replace
        intended = self.out.resolve()
        def fail_export_commit(src, dst, *args, **kwargs):
            if Path(dst).resolve() == intended:
                raise OSError('injected final publish failure')
            return original_replace(src, dst, *args, **kwargs)
        with patch('os.replace', side_effect=fail_export_commit):
            with self.assertRaises(OSError):
                mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.vault.exists())

    def test_15_publish_failure_restores_previous_vault(self):
        self.out.write_bytes(b'PREVIOUS-EXPORT')
        self.vault.write_bytes(b'PREVIOUS-VAULT')
        original_replace = os.replace
        intended = self.out.resolve()
        def fail_export_commit(src, dst, *args, **kwargs):
            if Path(dst).resolve() == intended:
                raise OSError('injected final publish failure')
            return original_replace(src, dst, *args, **kwargs)
        with patch('os.replace', side_effect=fail_export_commit):
            with self.assertRaises(OSError):
                mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertEqual(self.out.read_bytes(), b'PREVIOUS-EXPORT')
        self.assertEqual(self.vault.read_bytes(), b'PREVIOUS-VAULT')

    def test_16_ordinary_mask_and_restore(self):
        rep = mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertEqual(rep.masked_path, self.out)
        self.assertTrue(self.out.exists())
        self.assertTrue(self.vault.exists())
        self.assertIn('#EMAIL_1#', self.out.read_text(encoding='utf-8'))
        self.assertNotIn('stage16.test@example.invalid', self.vault.read_text(encoding='utf-8'))
        restored, unknown = unmask_document(self.out, self.vault,
                                             out=self.dir / 'restored.txt', passphrase=PASSWORD)
        self.assertFalse(unknown)
        self.assertEqual(restored.read_bytes(), self.src.read_bytes())

    def test_17_no_write_still_persists_encrypted_vault(self):
        rep = mask_document(self.src, out=self.out, vault_path=self.vault,
                            passphrase=PASSWORD, write=False)
        self.assertIsNone(rep.masked_path)
        self.assertFalse(self.out.exists())
        self.assertTrue(self.vault.exists())
        self.assertEqual(Vault.load(self.vault, PASSWORD).total_replacements(), len(rep.spans))

    def test_18_cannot_overwrite_source(self):
        before = self.src.read_bytes()
        with self.assertRaises(ValueError):
            mask_document(self.src, out=self.src, vault_path=self.vault, passphrase=PASSWORD)
        self.assertEqual(self.src.read_bytes(), before)
        self.assertFalse(self.vault.exists())

    def test_19_vault_cannot_overwrite_source(self):
        before = self.src.read_bytes()
        with self.assertRaises(ValueError):
            mask_document(self.src, out=self.out, vault_path=self.src, passphrase=PASSWORD)
        self.assertEqual(self.src.read_bytes(), before)
        self.assertFalse(self.out.exists())

    def test_20_export_and_vault_cannot_share_path(self):
        with self.assertRaises(ValueError):
            mask_document(self.src, out=self.out, vault_path=self.out, passphrase=PASSWORD)
        self.assertFalse(self.out.exists())

    def test_21_export_with_existing_output_successfully_replaced(self):
        self.out.write_bytes(b'PREVIOUS')
        self.vault.write_bytes(b'OLD-VAULT')
        report = mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertNotEqual(self.out.read_bytes(), b'PREVIOUS')
        self.assertEqual(Vault.load(self.vault,PASSWORD).total_replacements(),len(report.spans))

    def test_22_no_stage_files_remain_on_success(self):
        mask_document(self.src, out=self.out, vault_path=self.vault, passphrase=PASSWORD)
        self.assertFalse([x for x in self.dir.iterdir() if x.name.startswith(('.masked_stage16_', '.vault_stage16_'))])

    def test_23_no_stage_files_remain_on_failure(self):
        with patch.object(Vault,'save',side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                mask_document(self.src,out=self.out,vault_path=self.vault,passphrase=PASSWORD)
        self.assertFalse([x for x in self.dir.iterdir() if x.name.startswith(('.masked_stage16_', '.vault_stage16_'))])

    def test_24_pdf_text_export_uses_expected_filename(self):
        try:
            import fitz
        except ImportError:
            self.skipTest('PyMuPDF unavailable')
        pdf = self.dir / 'sample.pdf'
        with fitz.open() as d:
            d.new_page().insert_text((70,80),'Email: stage16.test@example.invalid')
            d.save(pdf)
        result=mask_document(pdf, out=self.dir/'sample.masked.pdf',
                             vault_path=self.vault,passphrase=PASSWORD,pdf_redact=False)
        self.assertEqual(result.masked_path.suffix,'.txt')
        self.assertTrue(result.masked_path.is_file())
        self.assertTrue(self.vault.is_file())
        self.assertFalse((self.dir/'sample.masked.pdf').exists())

    def test_25_docx_format_and_vault_roundtrip(self):
        try:
            from docx import Document
        except ImportError:
            self.skipTest('python-docx unavailable')
        docpath=self.dir/'doc.docx';dest=self.dir/'doc.masked.docx'
        d=Document();p=d.add_paragraph('Адрес: stage16.test@example.invalid')
        p.runs[0].bold=True;d.save(docpath)
        result=mask_document(docpath,out=dest,vault_path=self.vault,passphrase=PASSWORD)
        self.assertTrue(result.masked_path.is_file())
        self.assertIn('#EMAIL_',Document(dest).paragraphs[0].text)
        restored,_=unmask_document(dest,self.vault,out=self.dir/'restored.docx',passphrase=PASSWORD)
        self.assertEqual(Document(restored).paragraphs[0].text,Document(docpath).paragraphs[0].text)

    def test_26_pdf_redact_and_encrypted_vault(self):
        try:
            import fitz
        except ImportError:
            self.skipTest('PyMuPDF unavailable')
        pdf = self.dir / 'sample.pdf'; dest=self.dir / 'sample.masked.pdf'
        with fitz.open() as d:
            d.new_page().insert_text((70,80),'Email: stage16.test@example.invalid')
            d.save(pdf)
        report=mask_document(pdf,out=dest,vault_path=self.vault,
                             passphrase=PASSWORD,pdf_redact=True)
        self.assertEqual(report.masked_path,dest)
        with fitz.open(dest) as d:
            self.assertNotIn('stage16.test@example.invalid',d[0].get_text())
        self.assertTrue(self.vault.is_file())


if __name__ == '__main__':
    unittest.main(verbosity=2)
