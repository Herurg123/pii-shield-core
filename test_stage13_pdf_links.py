# -*- coding: utf-8 -*-
"""Synthetic Stage 13 PDF URI annotation regression tests; no external traffic."""
from __future__ import annotations

from collections import Counter
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest

import fitz
from pii_shield import Vault, mask_document
from pii_shield.pdf_links import (
    capture_pdf_links, restore_pdf_links_only, verify_no_pdf_uri_links,
)

PASSWORD = 'STAGE13-SYNTHETIC-TEST-NOT-A-REAL-PASSWORD'
URI1 = 'mailto:pdf13.secret@example.invalid'
URI2 = 'https://example.invalid/private?name=synthetic13'
VISIBLE = 'pdf13.visible@example.invalid'
META = 'pdf13.metadata@example.invalid'
EMBED = b'pdf13.attachment@example.invalid'


def pdf_fixture(target, *, uris=True, attachment=True, metadata=True, pages=1,
                internal=False, extra_action=None):
    with fitz.open() as pdf:
        for n in range(pages):
            pdf.new_page().insert_text((70, 95), 'Contact: '+VISIBLE, fontsize=11)
        if uris:
            pdf[0].insert_link({'kind':fitz.LINK_URI,'from':fitz.Rect(70,110,330,135),'uri':URI1})
            if pages > 1:
                pdf[1].insert_link({'kind':fitz.LINK_URI,'from':fitz.Rect(70,145,340,170),'uri':URI2})
        if internal and pages > 1:
            pdf[0].insert_link({'kind':fitz.LINK_GOTO,'from':fitz.Rect(70,185,340,220),
                                'page':1,'to':fitz.Point(10,10)})
        if extra_action:
            page=pdf[0]
            page=pdf.reload_page(page)
            uri_links=[x for x in page.get_links() if x['kind']==fitz.LINK_URI]
            pdf.xref_set_key(uri_links[0]['xref'],extra_action[0],extra_action[1])
        if attachment:
            pdf.embfile_add('synthetic.txt',EMBED)
        if metadata:
            pdf.set_metadata({'author':META,'title':'synthetic title'})
        pdf.save(str(target),garbage=4,deflate=True)


class PDFLinksStage13(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='stage13_pdf_links_synthetic_')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.source=self.root/'original.pdf'
        self.out=self.root/'masked.pdf'
        self.vault=self.root/'vault.json'
        self.restored=self.root/'links_only_restored.pdf'
        pdf_fixture(self.source)

    def mask(self):
        return mask_document(self.source,out=self.out,vault_path=self.vault,
                             passphrase=PASSWORD,pdf_redact=True)

    def snapshot(self):
        return Vault.load(self.vault,PASSWORD).meta['pdf_links_v1']

    def test_01_source_unchanged(self):
        old=hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.mask()
        self.assertEqual(hashlib.sha256(self.source.read_bytes()).hexdigest(),old)

    def test_02_external_uri_annotation_removed(self):
        self.mask()
        with fitz.open(self.out) as pdf:
            self.assertFalse(pdf[0].get_links())

    def test_03_original_uri_not_in_export_bytes(self):
        self.mask()
        self.assertNotIn(URI1.encode(),self.out.read_bytes())
        self.assertNotIn(META.encode(),self.out.read_bytes())

    def test_04_uri_only_in_encrypted_vault(self):
        self.mask()
        self.assertEqual(self.snapshot()['links'][0]['uri'],URI1)
        raw=self.vault.read_bytes()
        self.assertIn(b'"encrypted": true',raw)
        self.assertNotIn(URI1.encode(),raw)

    def test_05_restore_uri_and_rectangle(self):
        self.mask()
        restore_pdf_links_only(self.out,self.restored,self.snapshot())
        self.assertEqual(capture_pdf_links(self.restored),capture_pdf_links(self.source))

    def test_06_only_links_restored_not_page_content(self):
        self.mask()
        restore_pdf_links_only(self.out,self.restored,self.snapshot())
        with fitz.open(self.restored) as pdf:
            txt=pdf[0].get_text()
            self.assertNotIn(VISIBLE,txt)
            self.assertIn('#EMAIL_',txt)

    def test_07_metadata_still_clean_after_uri_scrub(self):
        self.mask()
        with fitz.open(self.out) as pdf:
            self.assertFalse(pdf.metadata['author'])
            self.assertEqual(pdf.xref_get_key(-1,'Info')[0],'null')

    def test_08_embedded_payload_removed_but_still_blocked(self):
        r=self.mask()
        self.assertFalse(r.clean)
        with fitz.open(self.out) as pdf:
            self.assertFalse(pdf.embfile_names())
        from pii_shield.pdf_embedded import capture_pdf_embedded
        self.assertEqual(capture_pdf_embedded(self.source)['items'],
                         Vault.load(self.vault, PASSWORD).meta['pdf_embedded_v1']['items'])

    def test_09_only_uri_without_metadata_or_embedded_is_still_blocked(self):
        pdf_fixture(self.source,attachment=False,metadata=False)
        r=self.mask()
        self.assertFalse(r.clean)
        verify_no_pdf_uri_links(self.out)

    def test_10_no_uri_is_supported(self):
        pdf_fixture(self.source,uris=False,attachment=False,metadata=False)
        self.mask()
        self.assertEqual(self.snapshot()['links'],[])
        self.assertEqual(capture_pdf_links(self.out)['links'],[])

    def test_11_multiple_pages_links_round_trip(self):
        pdf_fixture(self.source,pages=2)
        self.mask()
        self.assertEqual(len(self.snapshot()['links']),2)
        restore_pdf_links_only(self.out,self.restored,self.snapshot())
        self.assertEqual(capture_pdf_links(self.source),capture_pdf_links(self.restored))

    def test_12_internal_navigation_survives(self):
        pdf_fixture(self.source,internal=True,pages=2)
        self.mask()
        with fitz.open(self.out) as pdf:
            kinds=[link['kind'] for link in pdf[0].get_links()]
            self.assertIn(fitz.LINK_GOTO,kinds)
            self.assertNotIn(fitz.LINK_URI,kinds)

    def test_13_cannot_overwrite_original_on_mask(self):
        old=self.source.read_bytes()
        with self.assertRaises(ValueError):
            mask_document(self.source,out=self.source,vault_path=self.vault,
                          passphrase=PASSWORD,pdf_redact=True)
        self.assertEqual(self.source.read_bytes(),old)

    def test_14_cannot_overwrite_masked_pdf_on_restore(self):
        self.mask()
        old=self.out.read_bytes()
        with self.assertRaises(ValueError):
            restore_pdf_links_only(self.out,self.out,self.snapshot())
        self.assertEqual(self.out.read_bytes(),old)

    def test_15_invalid_restore_snapshot_does_not_touch_destination(self):
        self.mask()
        self.restored.write_bytes(b'DO-NOT-REPLACE')
        broken=copy.deepcopy(self.snapshot());broken['links'][0]['uri']=''
        with self.assertRaises(ValueError):
            restore_pdf_links_only(self.out,self.restored,broken)
        self.assertEqual(self.restored.read_bytes(),b'DO-NOT-REPLACE')

    def test_16_wrong_page_count_does_not_touch_destination(self):
        self.mask()
        broken=copy.deepcopy(self.snapshot());broken['page_count']=2
        with self.assertRaisesRegex(ValueError,'страниц'):
            restore_pdf_links_only(self.out,self.restored,broken)
        self.assertFalse(self.restored.exists())

    def test_17_repeated_restore_cannot_duplicate_links(self):
        self.mask()
        restore_pdf_links_only(self.out,self.restored,self.snapshot())
        with self.assertRaisesRegex(ValueError,'уже содержит'):
            restore_pdf_links_only(self.restored,self.root/'duplicate.pdf',self.snapshot())

    def test_18_existing_destination_unchanged_when_source_unsupported(self):
        pdf_fixture(self.source,extra_action=('A/Next','<</S/URI/URI(mailto:other@example.invalid)>>'))
        self.out.write_bytes(b'KEEP-EXISTING-PDF')
        with self.assertRaises(ValueError):self.mask()
        self.assertEqual(self.out.read_bytes(),b'KEEP-EXISTING-PDF')
        self.assertFalse(self.vault.exists())

    def test_19_chained_next_action_rejected(self):
        pdf_fixture(self.source,extra_action=('A/Next','<</S/URI/URI(mailto:other@example.invalid)>>'))
        with self.assertRaisesRegex(ValueError,'Неподдерживаемая структура|Дополнительные'):
            self.mask()
        self.assertFalse(self.out.exists())

    def test_20_javascript_action_rejected(self):
        pdf_fixture(self.source,extra_action=('A/JS','(app.alert(test))'))
        with self.assertRaises(ValueError):self.mask()
        self.assertFalse(self.out.exists())

    def test_21_pdf_launch_action_rejected(self):
        pdf_fixture(self.source,extra_action=('A/S','/Launch'))
        with self.assertRaises(ValueError):self.mask()
        self.assertFalse(self.out.exists())

    def test_22_unknown_annotation_property_rejected(self):
        pdf_fixture(self.source,extra_action=('CustomSecret', '(private)'))
        with self.assertRaisesRegex(ValueError,'Неподдерживаемые свойства'):
            self.mask()
        self.assertFalse(self.out.exists())

    def test_23_no_password_no_export(self):
        with self.assertRaisesRegex(ValueError,'пароль'):
            mask_document(self.source,out=self.out,pdf_redact=True)
        self.assertFalse(self.out.exists())

    def test_24_mask_is_not_claimed_as_safe(self):
        self.assertFalse(self.mask().clean)

    def test_25_restore_rejects_missing_page_record(self):
        self.mask()
        bad=copy.deepcopy(self.snapshot());bad['links'][0]['page']=10
        with self.assertRaises(ValueError):
            restore_pdf_links_only(self.out,self.restored,bad)
        self.assertFalse(self.restored.exists())

    def test_26_no_duplicate_links_from_metadata_restore(self):
        from pii_shield.pdf_metadata import restore_pdf_metadata_only
        self.mask()
        intermediate=self.root/'metadata-restored.pdf'
        metadata=Vault.load(self.vault,PASSWORD).meta['pdf_metadata_v1']
        restore_pdf_metadata_only(self.out,intermediate,metadata)
        self.assertFalse(capture_pdf_links(intermediate)['links'])
        restore_pdf_links_only(intermediate,self.restored,self.snapshot())
        self.assertEqual(capture_pdf_links(self.restored),capture_pdf_links(self.source))


if __name__=='__main__':
    unittest.main(verbosity=2)
