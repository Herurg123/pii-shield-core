# -*- coding: utf-8 -*-
"""Synthetic Stage20 PDF Text annotations security and restoration regressions."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import fitz
from pii_shield.pipeline import mask_document
from pii_shield.vault import Vault
from pii_shield.pdf_annotations import (capture_pdf_text_notes,restore_pdf_text_notes_only,
    verify_pdf_text_notes_removed,_validate, MAX_CHARS)

PASSWORD = 'SYNTHETIC-STAGE20-ONLY-PASSWORD'
SECRET = 'hidden.stage20@example.invalid'

class Stage20PdfNotes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(prefix='stage20_pdf_test_')
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.src = self.root/'original.pdf'
        self.out = self.root/'masked.pdf'
        self.vpath = self.root/'vault.json'

    def make(self, *, notes=True, link=False, embedded=False, metadata=False, pages=1, annotated_only=False):
        with fitz.open() as pdf:
            for n in range(pages):
                p=pdf.new_page()
                if not annotated_only:
                    p.insert_text((55,55),'Visible: visible.stage20@example.invalid')
                if notes:
                    a=p.add_text_annot((80,110+n*8),SECRET + str(n))
                    a.set_info(title='Автор stage20 synthetic',subject='Subject stage20',
                               creationDate='D:20260101000000Z',modDate='D:20260202000000Z')
                    a.update()
                if link:
                    p.insert_link({'kind':fitz.LINK_URI,'from':fitz.Rect(50,150,210,175),
                                    'uri':'mailto:link.stage20@example.invalid'})
            if embedded:
                pdf.embfile_add('synth.txt',b'Synthetic attachment data')
            if metadata:
                pdf.set_metadata({'author':'stage20 author@example.invalid'})
            pdf.save(self.src)
    def run_mask(self, **kwargs):
        return mask_document(self.src,out=self.out,vault_path=self.vpath,
                             passphrase=PASSWORD,pdf_redact=True,**kwargs)
    def snapshot(self):
        return Vault.load(self.vpath,PASSWORD).meta['pdf_text_notes_v1']

    def test_01_regular_note_removed(self):
        self.make();self.run_mask();verify_pdf_text_notes_removed(self.out)
        with fitz.open(self.out) as p: self.assertFalse(list(p[0].annots() or []))
    def test_02_raw_note_string_not_in_export(self):
        self.make();self.run_mask();self.assertNotIn(SECRET.encode(),self.out.read_bytes())
    def test_03_info_author_and_subject_absent(self):
        self.make();self.run_mask();raw=self.out.read_bytes()
        self.assertNotIn(b'Author stage20 synthetic',raw)
        self.assertNotIn(b'Subject stage20',raw)
    def test_04_encrypted_vault_only(self):
        self.make();self.run_mask(); raw=self.vpath.read_bytes()
        self.assertNotIn(SECRET.encode(),raw);self.assertTrue(json.loads(raw)['encrypted'])
    def test_05_original_values_in_vault(self):
        self.make();self.run_mask();s=self.snapshot()
        self.assertEqual(s['notes'][0]['content'], SECRET+'0')
        self.assertEqual(s['notes'][0]['title'],'Автор stage20 synthetic')
        self.assertEqual(s['notes'][0]['subject'],'Subject stage20')
    def test_06_restore_note_text_and_metadata(self):
        self.make();self.run_mask();restored=restore_pdf_text_notes_only(self.out,self.root/'restored.pdf',self.snapshot())
        snap=capture_pdf_text_notes(restored)
        for name in ('content','title','subject','creationDate','modDate'):
            self.assertEqual(snap['notes'][0][name],self.snapshot()['notes'][0][name])
    def test_07_restore_not_page_text(self):
        self.make();self.run_mask();dest=self.root/'back.pdf';restore_pdf_text_notes_only(self.out,dest,self.snapshot())
        with fitz.open(dest) as p:self.assertNotIn('visible.stage20@example.invalid',p[0].get_text())
    def test_08_two_pages_restored(self):
        self.make(pages=2);self.run_mask();s=self.snapshot();self.assertEqual(len(s['notes']),2)
        dest=self.root/'back.pdf';restore_pdf_text_notes_only(self.out,dest,s)
        self.assertEqual(len(capture_pdf_text_notes(dest)['notes']),2)
    def test_09_no_notes_supported(self):
        self.make(notes=False);self.run_mask();self.assertEqual(self.snapshot()['notes'],[])
    def test_10_empty_page_with_note_supported(self):
        self.make(annotated_only=True);self.run_mask();verify_pdf_text_notes_removed(self.out)
    def test_11_hyperlink_and_note_combination(self):
        self.make(link=True);self.run_mask();verify_pdf_text_notes_removed(self.out)
        with fitz.open(self.out) as p:self.assertFalse(p[0].get_links())
    def test_12_embedded_and_metadata_combination(self):
        self.make(embedded=True,metadata=True);self.run_mask();verify_pdf_text_notes_removed(self.out)
        with fitz.open(self.out) as p:
            self.assertEqual(p.embfile_count(),0);self.assertFalse(p.metadata.get('author'))
    def test_13_source_unchanged(self):
        self.make();before=hashlib.sha256(self.src.read_bytes()).hexdigest();self.run_mask()
        self.assertEqual(before,hashlib.sha256(self.src.read_bytes()).hexdigest())
    def test_14_pdf_still_not_clean(self):
        self.make();self.assertFalse(self.run_mask().clean)
    def test_15_modified_export_cannot_restore(self):
        self.make();self.run_mask();other=self.root/'modified.pdf'
        with fitz.open(self.out) as p: p.set_metadata({'title':'changed'});p.save(other)
        target=self.root/'back.pdf'
        with self.assertRaises(ValueError):restore_pdf_text_notes_only(other,target,self.snapshot())
        self.assertFalse(target.exists())
    def test_16_wrong_vault_document_cannot_restore(self):
        self.make();self.run_mask();s=self.snapshot()
        with fitz.open(self.out) as p: p[0].insert_text((45,230),'Additional synthetic');p.save(self.root/'other.pdf')
        with self.assertRaises(ValueError):restore_pdf_text_notes_only(self.root/'other.pdf',self.root/'wrong.pdf',s)
    def test_17_invalid_snapshot_no_clobber(self):
        self.make();self.run_mask();s=self.snapshot();s['notes'][0]['content']=None
        dest=self.root/'existing.pdf';dest.write_bytes(b'DO NOT MODIFY')
        with self.assertRaises(ValueError):restore_pdf_text_notes_only(self.out,dest,s)
        self.assertEqual(dest.read_bytes(),b'DO NOT MODIFY')
    def test_18_empty_binding_rejected(self):
        self.make();self.run_mask();s=self.snapshot();s['binding']=None
        with self.assertRaises(ValueError):restore_pdf_text_notes_only(self.out,self.root/'bad.pdf',s)
    def test_19_unknown_annotation_field_rejected(self):
        self.make()
        with fitz.open(self.src) as p:
            p.xref_set_key(p[0].first_annot.xref,'RC','(secret-rich-text)')
            p.save(self.root/'unsupported.pdf')
        self.src=self.root/'unsupported.pdf'
        with self.assertRaises(ValueError):self.run_mask()
        self.assertFalse(self.out.exists())
    def test_20_unsupported_subtype_rejected(self):
        self.make(notes=False)
        with fitz.open(self.src) as p:
            p[0].add_rect_annot(fitz.Rect(80,90,180,125))
            p.save(self.root/'unsupported.pdf')
        self.src=self.root/'unsupported.pdf'
        with self.assertRaises(ValueError):self.run_mask()
        self.assertFalse(self.out.exists())
    def test_21_long_note_rejected(self):
        self.make(notes=False)
        with fitz.open(self.src) as p:
            p[0].add_text_annot((80,100),'a'*(MAX_CHARS+1))
            p.save(self.root/'long.pdf')
        self.src=self.root/'long.pdf'
        with self.assertRaises(ValueError):self.run_mask()
        self.assertFalse(self.out.exists())
    def test_22_existing_export_preserved_on_reject(self):
        self.make(notes=False)
        with fitz.open(self.src) as p:
            p[0].add_rect_annot(fitz.Rect(80,90,180,125))
            p.save(self.root/'unsupported.pdf')
        self.src=self.root/'unsupported.pdf';self.out.write_bytes(b'OLD OUTPUT')
        with self.assertRaises(ValueError):self.run_mask()
        self.assertEqual(self.out.read_bytes(),b'OLD OUTPUT')
    def test_23_original_not_overwritten(self):
        self.make();raw=self.src.read_bytes()
        with self.assertRaises(ValueError):mask_document(self.src,out=self.src,vault_path=self.vpath,
                                                        passphrase=PASSWORD,pdf_redact=True)
        self.assertEqual(self.src.read_bytes(),raw)
    def test_24_notes_and_links_restore_separate(self):
        self.make(link=True);self.run_mask();s=self.snapshot()
        dest=self.root/'back.pdf';restore_pdf_text_notes_only(self.out,dest,s)
        with fitz.open(dest) as p:
            self.assertEqual(p[0].get_links(),[])
            self.assertEqual(len(list(p[0].annots() or [])),1)
    def test_25_unchanged_mask_refuses_duplicate_restore(self):
        self.make();self.run_mask();dest=self.root/'back.pdf'
        restore_pdf_text_notes_only(self.out,dest,self.snapshot())
        with self.assertRaises(ValueError):restore_pdf_text_notes_only(dest,self.root/'twice.pdf',self.snapshot())
    def test_26_multiple_notes_on_same_page(self):
        self.make()
        with fitz.open(self.src) as pdf:
            pdf[0].add_text_annot((130,140),'second.stage20@example.invalid')
            pdf.save(self.root/'with_two.pdf')
        self.src=self.root/'with_two.pdf'
        self.run_mask();self.assertEqual(len(self.snapshot()['notes']),2)
        verify_pdf_text_notes_removed(self.out)
    def test_27_does_not_create_vault_if_bad_note(self):
        self.make(notes=False)
        with fitz.open(self.src) as p:
            p[0].add_rect_annot(fitz.Rect(10,10,20,20));p.save(self.root/'bad.pdf')
        self.src=self.root/'bad.pdf'
        with self.assertRaises(ValueError):self.run_mask()
        self.assertFalse(self.vpath.exists())

if __name__=='__main__':unittest.main(verbosity=2)
