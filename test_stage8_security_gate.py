# -*- coding: utf-8 -*-
"""Synthetic regression tests of the Stage 8 fail-closed document safety gate."""
from __future__ import annotations
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pii_shield import mask_document, mask_text, unmask_document
from pii_shield.masker import LeakGuardError
from pii_shield.pipeline import ask_document
from pii_shield.security_audit import audit_file

PASSWORD = 'ONLY-SYNTHETIC-REGRESSION-2026'


class Stage8Safety(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='stage8_synthetic_')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def docx_fixture(self):
        import docx
        p = self.root / 'synthetic.docx'
        d = docx.Document()
        d.add_paragraph('Пишите на synthetic@example.invalid')
        d.core_properties.author = 'synthetic.author@example.invalid'
        d.save(p)
        return p

    def pdf_fixture(self, *, image_only=False):
        import fitz
        p = self.root / 'synthetic.pdf'
        d = fitz.open()
        page = d.new_page()
        if not image_only:
            page.insert_text((72, 72), 'synthetic@example.invalid')
        else:
            page.draw_rect(fitz.Rect(60, 60, 130, 130))
        d.set_metadata({'author':'synthetic.author@example.invalid'})
        d.embfile_add('synthetic.txt', b'synthetic.attachment@example.invalid')
        d.save(p)
        d.close()
        return p

    def test_01_docx_metadata_blocks_clean_status(self):
        src=self.docx_fixture()
        r=mask_document(src,passphrase=PASSWORD)
        self.assertFalse(r.clean)
        self.assertIn('audit:docx-metadata',{f.kind for f in r.residual})
        self.assertNotIn('synthetic.author@example.invalid',str(r.residual))

    def test_02_pdf_metadata_and_attachment_block_clean(self):
        src=self.pdf_fixture()
        r=mask_document(src,passphrase=PASSWORD)
        self.assertFalse(r.clean)
        kinds={f.kind for f in r.residual}
        self.assertIn('audit:pdf-metadata', kinds)
        self.assertIn('audit:pdf-attachments', kinds)

    def test_03_pdf_nontext_page_blocks_clean(self):
        src=self.pdf_fixture(image_only=True)
        r=mask_document(src,passphrase=PASSWORD)
        self.assertFalse(r.clean)
        self.assertIn('audit:pdf-nontext-page',{f.kind for f in r.residual})

    def test_04_unknown_tag_must_not_create_restored_file(self):
        src=self.root/'unknown.txt'
        src.write_text('Ответ: #PERSON_999999#.',encoding='utf-8')
        vault=mask_text('Петров Иван Иванович').vault
        v=self.root/'vault.json'
        vault.save(v,PASSWORD)
        out=self.root/'restored.txt'
        with self.assertRaisesRegex(ValueError,'неизвестных тегов'):
            unmask_document(src,v,out,mode='canonical',passphrase=PASSWORD)
        self.assertFalse(out.exists())

    def test_05_unknown_tag_must_not_overwrite_existing_output(self):
        src=self.root/'unknown.txt'
        src.write_text('Ответ: #PERSON_999999#.',encoding='utf-8')
        v=self.root/'vault.json'
        mask_text('Петров Иван Иванович').vault.save(v,PASSWORD)
        out=self.root/'restored.txt'
        out.write_text('UNCHANGED',encoding='utf-8')
        with self.assertRaises(ValueError):
            unmask_document(src,v,out,mode='canonical',passphrase=PASSWORD)
        self.assertEqual(out.read_text(encoding='utf-8'),'UNCHANGED')

    def test_06_txt_encrypted_roundtrip_still_exact(self):
        src=self.root/'source.txt'
        sample='Иванов Иван Иванович, письмо ivan@example.invalid.'
        src.write_text(sample,encoding='utf-8')
        r=mask_document(src,passphrase=PASSWORD)
        self.assertTrue(r.clean,r.residual)
        output,unknown=unmask_document(r.masked_path,r.vault_path,passphrase=PASSWORD)
        self.assertEqual(output.read_text(encoding='utf-8'),sample)
        self.assertFalse(unknown)
        self.assertTrue(json.loads(r.vault_path.read_text(encoding='utf-8'))['encrypted'])

    def test_07_ask_document_blocks_hidden_even_with_force(self):
        src=self.docx_fixture()
        with self.assertRaises(LeakGuardError):
            ask_document(src,'Обработай',provider='openai',passphrase=PASSWORD,allow_unverified=True)

    def test_08_mcp_scan_disallows_hidden_docx(self):
        import mcp_server
        src=self.docx_fixture()
        report=mcp_server.t_scan_document({'path':str(src)})
        self.assertFalse(report['safe_to_send'])
        self.assertTrue(any(x['kind'].startswith('audit:') for x in report['residual']))

    def test_09_cli_verify_disallows_hidden_docx(self):
        from pii_shield.cli import main
        src=self.docx_fixture()
        self.assertEqual(main(['verify',str(src)]),1)

    def test_10_unaudited_formats_are_not_marked_clean(self):
        src=self.root/'source.csv'
        src.write_text('Имя\nПетров Иван Иванович',encoding='utf-8')
        r=mask_document(src,passphrase=PASSWORD)
        self.assertFalse(r.clean)
        self.assertIn('audit:not-yet-audited',{f.kind for f in r.residual})

    def test_11_failed_audit_is_fail_closed(self):
        p=self.root/'invalid.docx'
        p.write_bytes(b'corrupt')
        self.assertIn('audit:failed',{f.kind for f in audit_file(p)})

    def test_12_mcp_document_disallows_hidden_docx(self):
        import mcp_server
        src=self.docx_fixture()
        with patch.dict(os.environ,{'DOCS_MASKED_VAULT_PASSPHRASE':PASSWORD}):
            r=mcp_server.t_mask_document({'path':str(src)})
            self.assertFalse(r['safe_to_send'])
            self.assertTrue(Path(r['vault_path']).is_file())

    def test_13_restore_valid_tag_still_works(self):
        p=self.root/'masked.txt'
        p.write_text('Ответственный: #PERSON_1#.',encoding='utf-8')
        v=self.root/'vault.json'
        mask_text('Петров Иван Иванович').vault.save(v,PASSWORD)
        out,unknown=unmask_document(p,v,passphrase=PASSWORD,mode='canonical')
        self.assertFalse(unknown)
        self.assertIn('Петров Иван Иванович',out.read_text(encoding='utf-8'))

    def test_14_even_simple_docx_requires_deep_audit(self):
        import docx
        p=self.root/'simple.docx'
        d=docx.Document()
        d.add_paragraph('Текст без идентификаторов')
        d.save(p)
        r=mask_document(p,passphrase=PASSWORD)
        self.assertFalse(r.clean)
        self.assertIn('audit:deep-audit-required',{f.kind for f in r.residual})

    def test_15_pdf_metadata_audit_does_not_log_sensitive_values(self):
        p=self.pdf_fixture()
        findings=audit_file(p)
        self.assertNotIn('synthetic.author@example.invalid',str(findings))
        self.assertTrue(findings)


if __name__=='__main__':
    unittest.main(verbosity=2)
