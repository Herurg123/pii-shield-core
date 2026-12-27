# -*- coding: utf-8 -*-
"""Stage 21 regression suite; synthetic data only; no network or real documents."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
from unittest import mock
from pathlib import Path
import tempfile
import unittest

import fitz

from pii_shield.pdf_bookmarks import (capture_pdf_bookmarks, restore_pdf_bookmarks_only,
                                       scrub_pdf_bookmarks_export)
from pii_shield.pipeline import mask_document
from pii_shield.vault import Vault

PASSWORD='synthetic-stage21-password-for-tests'
SECRET='Синтетический секрет проекта 21'


class PdfBookmarkSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='stage21_synthetic_')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.source=self.root/'original.pdf'
        self.output=self.root/'masked.pdf'
        self.vault=self.root/'vault.json'

    def make(self, toc=None, build=None):
        pdf=fitz.open()
        for _ in range(3):pdf.new_page()
        pdf[0].insert_text((80,100),'ordinary example')
        if toc is None:toc=[[1,SECRET,1],[2,'Another Private Title',2],[1,'Part Three',3]]
        if toc:pdf.set_toc(toc)
        if build:build(pdf)
        pdf.save(str(self.source),garbage=4,deflate=True)
        pdf.close()

    def process(self):
        return mask_document(self.source,out=self.output,vault_path=self.vault,
                             passphrase=PASSWORD,pdf_redact=True)

    def test_01_bookmark_titles_not_in_export(self):
        self.make();report=self.process()
        with fitz.open(self.output) as pdf:
            titles=[r[1] for r in pdf.get_toc()]
            self.assertNotIn(SECRET,titles)
            self.assertTrue(all(t.startswith('Раздел ') for t in titles))
            self.assertEqual([r[0] for r in pdf.get_toc()],[1,2,1])
            self.assertEqual([r[2] for r in pdf.get_toc()],[1,2,3])
        self.assertFalse(report.clean)

    def test_02_bookmark_restored_from_encrypted_vault(self):
        self.make();self.process()
        raw=json.loads(self.vault.read_text(encoding='utf-8'))
        self.assertTrue(raw['encrypted']);self.assertNotIn(SECRET,self.vault.read_text(encoding='utf-8'))
        snapshot=Vault.load(self.vault,PASSWORD).meta['pdf_bookmarks_v1']
        restore_pdf_bookmarks_only(self.output,self.root/'restored.pdf',snapshot)
        with fitz.open(self.root/'restored.pdf') as pdf:
            self.assertEqual(pdf.get_toc(),[[1,SECRET,1],[2,'Another Private Title',2],[1,'Part Three',3]])

    def test_03_no_bookmarks_document_supported(self):
        self.make(toc=[]);self.process()
        with fitz.open(self.output) as pdf:self.assertEqual(pdf.get_toc(),[])

    def test_04_no_original_title_in_pdf_objects(self):
        self.make();self.process()
        with fitz.open(self.output) as pdf:
            for n in range(1,pdf.xref_length()):
                if 'Title' in pdf.xref_get_keys(n):
                    title=pdf.xref_get_key(n,'Title')[1]
                    self.assertNotEqual(title,SECRET)

    def test_05_modifying_pdf_blocks_restoration(self):
        self.make();self.process()
        snapshot=Vault.load(self.vault,PASSWORD).meta['pdf_bookmarks_v1']
        with fitz.open(self.output) as pdf:
            pdf[0].insert_text((80,200),'changed')
            pdf.save(str(self.root/'tampered.pdf'))
        with self.assertRaises(ValueError):
            restore_pdf_bookmarks_only(self.root/'tampered.pdf',self.root/'restored.pdf',snapshot)
        self.assertFalse((self.root/'restored.pdf').exists())

    def test_06_different_project_vault_refused(self):
        self.make();self.process()
        snap=Vault.load(self.vault,PASSWORD).meta['pdf_bookmarks_v1']
        modified=copy.deepcopy(snap);modified['nonce']='0'*24
        with self.assertRaises(ValueError):restore_pdf_bookmarks_only(self.output,self.root/'restore.pdf',modified)

    def test_07_corrupt_level_refused(self):
        self.make();snap=capture_pdf_bookmarks(self.source)
        snap['bookmarks'][0]['level']=7
        with self.assertRaises(ValueError):scrub_pdf_bookmarks_export(self.source,snap)

    def test_08_corrupt_page_refused(self):
        self.make();snap=capture_pdf_bookmarks(self.source)
        snap['bookmarks'][0]['page']=99
        with self.assertRaises(ValueError):scrub_pdf_bookmarks_export(self.source,snap)

    def test_09_corrupt_nonce_refused(self):
        self.make();snap=capture_pdf_bookmarks(self.source)
        snap['nonce']='broken'
        with self.assertRaises(ValueError):scrub_pdf_bookmarks_export(self.source,snap)

    def test_10_corrupt_binding_refused(self):
        self.make();snap=capture_pdf_bookmarks(self.source)
        snap['binding']='bad'
        with self.assertRaises(ValueError):scrub_pdf_bookmarks_export(self.source,snap)

    def test_11_no_overwrite_input_on_restore(self):
        self.make();self.process()
        snap=Vault.load(self.vault,PASSWORD).meta['pdf_bookmarks_v1']
        with self.assertRaises(ValueError):restore_pdf_bookmarks_only(self.output,self.output,snap)

    def test_12_wrong_password_blocks_vault(self):
        self.make();self.process()
        with self.assertRaises(Exception):Vault.load(self.vault,'wrong password')

    def test_13_missing_password_blocks_export(self):
        self.make()
        with self.assertRaises(ValueError):mask_document(self.source,out=self.output,vault_path=self.vault,pdf_redact=True)
        self.assertFalse(self.output.exists());self.assertFalse(self.vault.exists())

    def test_14_source_pdf_is_unchanged(self):
        self.make();before=hashlib.sha256(self.source.read_bytes()).digest()
        self.process();self.assertEqual(hashlib.sha256(self.source.read_bytes()).digest(),before)

    def test_15_unknown_remote_bookmark_action_refused(self):
        self.make()
        with fitz.open(self.source) as pdf:
            xref=pdf.get_toc(simple=False)[0][3]['xref']
            pdf.xref_set_key(xref,'A','<</S/URI/URI(https://example.invalid/secret)>>')
            pdf.save(str(self.root/'nonlocal.pdf'))
        self.source=self.root/'nonlocal.pdf'
        with self.assertRaises(ValueError):self.process()
        self.assertFalse(self.output.exists())

    def test_16_js_openaction_refused_before_export(self):
        self.make(build=lambda p:p.xref_set_key(p.pdf_catalog(),'OpenAction','<</S/JavaScript/JS(secret)>>'))
        with self.assertRaises(ValueError):self.process()
        self.assertFalse(self.output.exists());self.assertFalse(self.vault.exists())

    def test_17_js_page_action_refused_before_export(self):
        self.make(build=lambda p:p.xref_set_key(p[0].xref,'AA','<</O<</S/JavaScript/JS(secret)>>>>'))
        with self.assertRaises(ValueError):self.process()
        self.assertFalse(self.output.exists());self.assertFalse(self.vault.exists())

    def test_18_pdf_form_refused_before_export(self):
        def widget(pdf):
            w=fitz.Widget();w.field_name='client_number';w.field_type=fitz.PDF_WIDGET_TYPE_TEXT
            w.rect=fitz.Rect(80,180,240,220);w.field_value='synthetic-internal-secret'
            pdf[0].add_widget(w)
        self.make(build=widget)
        with self.assertRaises(ValueError):self.process()
        self.assertFalse(self.output.exists());self.assertFalse(self.vault.exists())

    def test_19_hidden_text_refused_before_export(self):
        self.make(build=lambda p:p[0].insert_text((80,190),'hidden_secret',render_mode=3))
        with self.assertRaises(ValueError):self.process()
        self.assertFalse(self.output.exists());self.assertFalse(self.vault.exists())

    def test_20_nonstandard_toc_refused(self):
        self.make(toc=[[1,SECRET,1]])
        with fitz.open(self.source) as pdf:
            xref=pdf.get_toc(simple=False)[0][3]['xref']
            pdf.xref_set_key(xref,'A','<</S/Launch/F(test.exe)>>')
            pdf.save(str(self.root/'launch.pdf'))
        self.source=self.root/'launch.pdf'
        with self.assertRaises(ValueError):self.process()
        self.assertFalse(self.output.exists())

    def test_21_existing_destination_preserved_on_error(self):
        self.make(build=lambda p:p[0].insert_text((80,190),'hidden_secret',render_mode=3))
        self.output.write_bytes(b'PREVIOUS_EXPORT')
        self.vault.write_bytes(b'PREVIOUS_VAULT')
        with self.assertRaises(ValueError):self.process()
        self.assertEqual(self.output.read_bytes(),b'PREVIOUS_EXPORT')
        self.assertEqual(self.vault.read_bytes(),b'PREVIOUS_VAULT')

    def test_22_two_projects_get_different_neutral_titles(self):
        self.make();self.process()
        with fitz.open(self.output) as p:titles1=[row[1] for row in p.get_toc()]
        # Same original source with a separate output/Vault
        self.output=self.root/'other.pdf';self.vault=self.root/'other.vault.json'
        self.process()
        with fitz.open(self.output) as p:titles2=[row[1] for row in p.get_toc()]
        self.assertNotEqual(titles1,titles2)

    def test_23_restore_with_wrong_snapshot_bound_pdf_is_refused(self):
        self.make();self.process()
        snap1=Vault.load(self.vault,PASSWORD).meta['pdf_bookmarks_v1']
        self.output=self.root/'other.pdf';self.vault=self.root/'other.vault.json'
        self.process()
        with self.assertRaises(ValueError):restore_pdf_bookmarks_only(self.output,self.root/'restored.pdf',snap1)

    def test_24_bookmark_text_only_restoration_does_not_claim_page_restoration(self):
        self.make();self.process()
        snap=Vault.load(self.vault,PASSWORD).meta['pdf_bookmarks_v1']
        restore_pdf_bookmarks_only(self.output,self.root/'restored.pdf',snap)
        with fitz.open(self.root/'restored.pdf') as p:
            self.assertTrue(p[0].get_text().startswith('ordinary example'))
            self.assertEqual(p.get_toc()[0][1],SECRET)


    def _assert_all_pdf_handles_closed_before_replace(self, callback):
        """Simulate WinError 5 whenever rename occurs with an open PyMuPDF doc."""
        true_open = fitz.open
        true_replace = os.replace
        opened=[]
        replaced=[]

        def tracking_open(*args, **kwargs):
            document=true_open(*args, **kwargs)
            opened.append(document)
            return document

        def windows_replace(source, dest):
            if any(not document.is_closed for document in opened):
                raise PermissionError(5, 'Windows: PDF file still open at replace')
            replaced.append((str(source),str(dest)))
            return true_replace(source,dest)

        with mock.patch('fitz.open',side_effect=tracking_open), \
             mock.patch('pii_shield.pdf_bookmarks.os.replace',side_effect=windows_replace):
            callback()
        self.assertEqual(len(replaced),1)
        self.assertTrue(all(document.is_closed for document in opened))

    def test_25_windows_locked_destination_prevented_in_scrub(self):
        self.make()
        snapshot=capture_pdf_bookmarks(self.source)
        shutil.copyfile(self.source,self.output)
        self._assert_all_pdf_handles_closed_before_replace(
            lambda: scrub_pdf_bookmarks_export(self.output,snapshot))
        self.assertIsNotNone(snapshot['binding'])
        with fitz.open(self.output) as pdf:
            self.assertTrue(all(row[1].startswith('Раздел ') for row in pdf.get_toc()))

    def test_26_windows_pdf_handles_closed_before_restore(self):
        self.make()
        self.process()
        snapshot=Vault.load(self.vault,PASSWORD).meta['pdf_bookmarks_v1']
        restored=self.root/'restored.pdf'
        self._assert_all_pdf_handles_closed_before_replace(
            lambda: restore_pdf_bookmarks_only(self.output,restored,snapshot))
        with fitz.open(restored) as pdf:
            self.assertEqual(pdf.get_toc()[0][1],SECRET)

if __name__=='__main__':unittest.main(verbosity=2)
