# -*- coding: utf-8 -*-
"""Stage 14 synthetic-only PDF EmbeddedFiles tests, no external services."""
from __future__ import annotations
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import fitz
from pii_shield import mask_document
from pii_shield.pdf_embedded import (capture_pdf_embedded, restore_pdf_embedded_only,
                                     verify_no_pdf_embedded, _validate_snapshot)
from pii_shield.vault import Vault

PASSWORD = 'SYNTHETIC-STAGE14-TEST-PASSWORD-ONLY'
DATA = b'SYNTHETIC-PDF-EMBEDDED-CONFIDENTIAL-test.attachment@example.invalid'


class EmbeddedFilesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='stage14_synth_')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.src = self.root / 'source.pdf'
        self.out = self.root / 'masked.pdf'
        self.vpath = self.root / 'vault.json'

    def create(self, entries=None, *, text=True, link=False, meta=False):
        pdf = fitz.open()
        page = pdf.new_page()
        if text:
            page.insert_text((70,90),'Contact: synthetic.visible@example.invalid')
        if link:
            page.insert_link({'kind': fitz.LINK_URI, 'from': fitz.Rect(70, 120, 250, 155),
                              'uri': 'mailto:synthetic.link@example.invalid'})
        if meta:
            pdf.set_metadata({'author': 'synthetic.author@example.invalid'})
        for row in entries if entries is not None else [('notes.txt', DATA)]:
            name, contents = row
            pdf.embfile_add(name, contents, filename=name, ufilename=name,
                            desc='synthetic document')
        pdf.save(self.src)
        pdf.close()

    def mask(self, **kwargs):
        return mask_document(self.src, out=self.out, vault_path=self.vpath,
                             passphrase=PASSWORD, pdf_redact=True, **kwargs)

    def test_attachment_removed(self):
        self.create(); self.mask()
        verify_no_pdf_embedded(self.out)
        with fitz.open(self.out) as pdf:
            self.assertEqual(pdf.embfile_count(),0)

    def test_physical_payload_absent_from_export(self):
        self.create(); self.mask()
        self.assertNotIn(DATA,self.out.read_bytes())
        with fitz.open(self.out) as pdf:
            self.assertFalse(any(pdf.xref_get_key(i,'Type')==('name','/EmbeddedFile')
                                 for i in range(1,pdf.xref_length())))

    def test_vault_encrypted(self):
        self.create(); self.mask()
        raw=self.vpath.read_bytes()
        self.assertNotIn(DATA,raw)
        self.assertNotIn(b'notes.txt',raw)
        self.assertTrue(json.loads(raw)['encrypted'])

    def test_vault_stores_exact_bytes(self):
        self.create(); self.mask()
        v=Vault.load(self.vpath,PASSWORD)
        obj=v.meta['pdf_embedded_v1']['items'][0]
        self.assertEqual(base64.b64decode(obj['data_b64']),DATA)

    def test_restores_attachment_bytes_only(self):
        self.create(); self.mask()
        snap=Vault.load(self.vpath,PASSWORD).meta['pdf_embedded_v1']
        result=restore_pdf_embedded_only(self.out,self.root/'attachment-only.pdf',snap)
        with fitz.open(result) as pdf:
            self.assertEqual(pdf.embfile_get('notes.txt'),DATA)
            # This helper does not reverse page redactions.
            self.assertNotIn('synthetic.visible@example.invalid',pdf[0].get_text())

    def test_multiple_different_attachments(self):
        self.create([('a.txt', b'alpha@example.invalid'),('b.dat',DATA)])
        self.mask();snap=Vault.load(self.vpath,PASSWORD).meta['pdf_embedded_v1']
        self.assertEqual(len(snap['items']),2)
        x=restore_pdf_embedded_only(self.out,self.root/'restored.pdf',snap)
        with fitz.open(x) as pdf:
            self.assertEqual(set(pdf.embfile_names()),{'a.txt','b.dat'})
            self.assertEqual(pdf.embfile_get('b.dat'),DATA)

    def test_unicode_name(self):
        self.create([('Приложение.txt', DATA)])
        self.mask();snap=Vault.load(self.vpath,PASSWORD).meta['pdf_embedded_v1']
        self.assertEqual(snap['items'][0]['name'],'Приложение.txt')
        restored=restore_pdf_embedded_only(self.out,self.root/'restored.pdf',snap)
        self.assertEqual(capture_pdf_embedded(restored),snap)

    def test_empty_attachment_supported(self):
        self.create([('empty.dat', b'')]); self.mask()
        snap=Vault.load(self.vpath,PASSWORD).meta['pdf_embedded_v1']
        self.assertEqual(base64.b64decode(snap['items'][0]['data_b64']),b'')

    def test_no_attachments(self):
        self.create([]); self.mask();verify_no_pdf_embedded(self.out)
        self.assertEqual(capture_pdf_embedded(self.out)['items'],[])

    def test_visible_text_still_redacted(self):
        self.create();self.mask()
        with fitz.open(self.out) as pdf:
            txt=pdf[0].get_text()
            self.assertNotIn('synthetic.visible@example.invalid',txt)
            self.assertIn('#EMAIL_',txt)

    def test_links_and_metadata_cleaned_together(self):
        self.create(link=True,meta=True);self.mask()
        with fitz.open(self.out) as pdf:
            self.assertFalse(pdf.embfile_names())
            self.assertFalse(pdf[0].get_links())
            self.assertEqual(pdf.xref_get_key(-1,'Info')[0],'null')

    def test_pdf_remains_blocked(self):
        self.create();self.assertFalse(self.mask().clean)

    def test_source_is_unchanged(self):
        self.create();src_hash=hashlib.sha256(self.src.read_bytes()).hexdigest();self.mask()
        self.assertEqual(hashlib.sha256(self.src.read_bytes()).hexdigest(),src_hash)

    def test_cannot_overwrite_source(self):
        self.create();old=self.src.read_bytes()
        with self.assertRaises(ValueError):
            mask_document(self.src,out=self.src,vault_path=self.vpath,passphrase=PASSWORD,pdf_redact=True)
        self.assertEqual(self.src.read_bytes(),old)

    def test_unknown_external_file_annotation_rejected(self):
        self.create()
        with fitz.open(self.src) as pdf:
            a=pdf[0].add_file_annot(fitz.Point(50,50),b'other-secret',filename='extra.txt')
            a.update();pdf.save(self.root/'tampered.pdf')
        self.src=self.root/'tampered.pdf'
        with self.assertRaises(ValueError):self.mask()
        self.assertFalse(self.out.exists())

    def test_associated_files_blocked(self):
        self.create()
        with fitz.open(self.src) as pdf:
            pdf.xref_set_key(pdf.pdf_catalog(),'AF','[]')
            pdf.save(self.root/'associated.pdf')
        self.src=self.root/'associated.pdf'
        with self.assertRaises(ValueError):self.mask()
        self.assertFalse(self.out.exists())

    def test_portfolio_blocked(self):
        self.create()
        with fitz.open(self.src) as pdf:
            pdf.xref_set_key(pdf.pdf_catalog(),'Collection','<< /Type /Collection >>')
            pdf.save(self.root/'portfolio.pdf')
        self.src=self.root/'portfolio.pdf'
        with self.assertRaises(ValueError):self.mask()
        self.assertFalse(self.out.exists())

    def test_size_limit_blocks_before_export(self):
        self.create([('oversized.bin',b'Z'*(2*1024*1024+1))])
        with self.assertRaises(ValueError):self.mask()
        self.assertFalse(self.out.exists())

    def test_max_file_count_blocks(self):
        self.create([(f'item{i:02}.txt',b'foo') for i in range(33)])
        with self.assertRaises(ValueError):self.mask()
        self.assertFalse(self.out.exists())

    def test_malformed_base64_rejected(self):
        self.create();snap=capture_pdf_embedded(self.src)
        snap['items'][0]['data_b64']='!!!!!'
        with self.assertRaises(ValueError):_validate_snapshot(snap)

    def test_corrupted_hash_rejected(self):
        self.create();snap=capture_pdf_embedded(self.src)
        snap['items'][0]['sha256']='0'*64
        with self.assertRaises(ValueError):_validate_snapshot(snap)

    def test_restore_blocks_overwriting_masked_pdf(self):
        self.create();self.mask();snap=capture_pdf_embedded(self.src)
        old=self.out.read_bytes()
        with self.assertRaises(ValueError):restore_pdf_embedded_only(self.out,self.out,snap)
        self.assertEqual(self.out.read_bytes(),old)

    def test_restore_rejects_preexisting_attachments(self):
        self.create();snap=capture_pdf_embedded(self.src)
        with self.assertRaises(ValueError):restore_pdf_embedded_only(self.src,self.root/'restored.pdf',snap)
        self.assertFalse((self.root/'restored.pdf').exists())

    def test_restore_rejects_invalid_snapshot_without_output(self):
        self.create();self.mask();snap=capture_pdf_embedded(self.src)
        snap['items'][0]['data_b64']='bad'
        with self.assertRaises(ValueError):restore_pdf_embedded_only(self.out,self.root/'restored.pdf',snap)
        self.assertFalse((self.root/'restored.pdf').exists())

    def test_restoration_preserves_other_masked_sanitization(self):
        self.create(link=True,meta=True);self.mask();snap=capture_pdf_embedded(self.src)
        restored=restore_pdf_embedded_only(self.out,self.root/'restored.pdf',snap)
        with fitz.open(restored) as pdf:
            self.assertEqual(pdf.xref_get_key(-1,'Info')[0],'null')
            self.assertFalse(pdf[0].get_links())

    def test_binary_attachment_supported(self):
        binary=bytes(range(256))*100
        self.create([('binary.bin',binary)]);self.mask()
        snap=Vault.load(self.vpath,PASSWORD).meta['pdf_embedded_v1']
        self.assertEqual(base64.b64decode(snap['items'][0]['data_b64']),binary)

    def test_attachment_not_in_masked_text(self):
        self.create();report=self.mask()
        self.assertNotIn('test.attachment@example.invalid',report.masked_text)

    def test_wrong_vault_password_rejected(self):
        self.create();self.mask()
        with self.assertRaises(Exception):Vault.load(self.vpath,'wrong password')

if __name__=='__main__': unittest.main(verbosity=2)
