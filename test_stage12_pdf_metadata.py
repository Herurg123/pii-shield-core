# -*- coding: utf-8 -*-
"""Stage 12 synthetic PDF Info+XMP security / restoration tests."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

import fitz

from pii_shield import Vault, mask_document, unmask_document
from pii_shield.pdf_metadata import (
    capture_pdf_metadata, restore_pdf_metadata_only, save_pdf_without_metadata,
)
from pii_shield.security_audit import audit_file

PASS = 'STAGE12-SYNTHETIC-NOT-PRODUCTION-PASSWORD'
META = 'author.pdf12@example.invalid'
TITLE = 'Report title.pdf12@example.invalid'
XMP_SECRET = 'xmp.pdf12@example.invalid'
LINK = 'mailto:link.pdf12@example.invalid'
EMBED = b'embedded.pdf12@example.invalid'
VISIBLE = 'visible.pdf12@example.invalid'
XMP = ('<x:xmpmeta xmlns:x="adobe:ns:meta/">'
       '<test>' + XMP_SECRET + '</test></x:xmpmeta>')


def create_pdf(path, *, metadata=True, xmp=True, link=True, attach=True, custom=False):
    pdf = fitz.open()
    page = pdf.new_page()
    page.insert_text((72, 100), 'Contact: ' + VISIBLE, fontsize=11)
    if metadata:
        pdf.set_metadata({'author': META, 'title': TITLE, 'keywords': 'private,sample',
                          'creationDate': 'D:20240206103000+03\'00\''})
    if xmp:
        pdf.set_xml_metadata(XMP)
    if link:
        page.insert_link({'kind': fitz.LINK_URI, 'from':fitz.Rect(72,120,280,145), 'uri':LINK})
    if attach:
        pdf.embfile_add('synthetic.txt', EMBED)
    if custom:
        info = pdf.xref_get_key(-1, 'Info')
        if info[0] == 'null':
            pdf.set_metadata({'title': 'Standard'})
            info = pdf.xref_get_key(-1, 'Info')
        xref=int(info[1].split()[0])
        pdf.xref_set_key(xref, 'PrivateCustomKey', fitz.get_pdf_str('custom.pdf12@example.invalid'))
    pdf.save(str(path), garbage=4, deflate=True)
    pdf.close()


class Stage12PdfMetadata(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='stage12_synthetic_')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.source=self.root/'source.pdf'
        self.out=self.root/'masked.pdf'
        self.vault=self.root/'vault.json'
        self.restored=self.root/'metadata_only.pdf'
        create_pdf(self.source)

    def mask(self):
        return mask_document(self.source, out=self.out, vault_path=self.vault,
                             passphrase=PASS, pdf_redact=True)

    def snapshot(self):
        return Vault.load(self.vault, PASS).meta['pdf_metadata_v1']

    def test_01_source_unchanged(self):
        before=hashlib.sha256(self.source.read_bytes()).digest()
        self.mask()
        self.assertEqual(before,hashlib.sha256(self.source.read_bytes()).digest())

    def test_02_info_removed(self):
        self.mask()
        with fitz.open(self.out) as pdf:
            self.assertFalse(pdf.metadata['author'])
            self.assertFalse(pdf.metadata['title'])
            self.assertEqual(pdf.xref_get_key(-1,'Info')[0], 'null')

    def test_03_xmp_removed(self):
        self.mask()
        with fitz.open(self.out) as pdf:
            self.assertFalse(pdf.get_xml_metadata())
            self.assertFalse(pdf.xref_xml_metadata())

    def test_04_no_secret_in_export_bytes(self):
        self.mask()
        raw=self.out.read_bytes()
        for secret in (META,TITLE,XMP_SECRET):
            self.assertNotIn(secret.encode(),raw)

    def test_05_snapshot_in_encrypted_vault(self):
        self.mask()
        raw=self.vault.read_bytes()
        self.assertIn(b'"encrypted": true',raw)
        for secret in (META,TITLE,XMP_SECRET):
            self.assertNotIn(secret.encode(),raw)
        self.assertEqual(self.snapshot()['info']['Author'],META)
        self.assertEqual(self.snapshot()['xmp'],XMP)

    def test_06_metadata_only_restore_roundtrip(self):
        self.mask()
        restore_pdf_metadata_only(self.out,self.restored,self.snapshot())
        original=capture_pdf_metadata(self.source)
        restored=capture_pdf_metadata(self.restored)
        self.assertEqual(restored['info'],original['info'])
        self.assertEqual(restored['xmp'],original['xmp'])

    def test_07_metadata_only_restoration_does_not_restore_visible_text(self):
        self.mask()
        restore_pdf_metadata_only(self.out,self.restored,self.snapshot())
        with fitz.open(self.restored) as doc:
            text=' '.join(page.get_text() for page in doc)
            self.assertNotIn(VISIBLE,text)
            self.assertIn('#EMAIL_',text)

    def test_08_visible_email_still_redacted(self):
        self.mask()
        with fitz.open(self.out) as doc:
            text=' '.join(page.get_text() for page in doc)
        self.assertNotIn(VISIBLE,text)
        self.assertIn('#EMAIL_',text)

    def test_09_link_removed_pdf_remains_blocked(self):
        report=self.mask()
        self.assertFalse(report.clean)
        with fitz.open(self.out) as doc:
            self.assertEqual(doc[0].get_links(), [])
        self.assertEqual(self.snapshot()['info']['Author'], META)
        self.assertEqual(Vault.load(self.vault, PASS).meta['pdf_links_v1']['links'][0]['uri'], LINK)

    def test_10_embedded_file_removed_and_saved_in_vault(self):
        report=self.mask()
        self.assertFalse(report.clean)
        with fitz.open(self.out) as doc:
            self.assertEqual(doc.embfile_names(), [])
        from pii_shield.pdf_embedded import capture_pdf_embedded
        self.assertEqual(capture_pdf_embedded(self.source)['items'],
                         Vault.load(self.vault, PASS).meta['pdf_embedded_v1']['items'])

    def test_11_no_metadata_source(self):
        create_pdf(self.source,metadata=False,xmp=False,link=False,attach=False)
        self.mask()
        snap=self.snapshot()
        self.assertFalse(snap['info'])
        self.assertFalse(snap['xmp'])
        restore_pdf_metadata_only(self.out,self.restored,snap)
        self.assertFalse(capture_pdf_metadata(self.restored)['xmp'])

    def test_12_only_xmp_source(self):
        create_pdf(self.source,metadata=False,xmp=True,link=False,attach=False)
        self.mask();restore_pdf_metadata_only(self.out,self.restored,self.snapshot())
        self.assertEqual(capture_pdf_metadata(self.restored)['xmp'],XMP)

    def test_13_only_info_source(self):
        create_pdf(self.source,metadata=True,xmp=False,link=False,attach=False)
        self.mask();restore_pdf_metadata_only(self.out,self.restored,self.snapshot())
        self.assertEqual(capture_pdf_metadata(self.restored)['info']['Title'],TITLE)

    def test_14_custom_info_key_is_rejected_without_output(self):
        create_pdf(self.source,custom=True)
        self.out.write_bytes(b'EXISTING-MASKED-OUTPUT')
        with self.assertRaisesRegex(ValueError,'Нестандартные ключи'):
            self.mask()
        self.assertEqual(self.out.read_bytes(),b'EXISTING-MASKED-OUTPUT')
        self.assertFalse(self.vault.exists())

    def test_15_password_missing_fails_before_writing(self):
        with self.assertRaisesRegex(ValueError,'пароль'):
            mask_document(self.source,out=self.out,pdf_redact=True)
        self.assertFalse(self.out.exists())

    def test_16_inplace_export_blocked(self):
        original=self.source.read_bytes()
        with self.assertRaises(ValueError):
            mask_document(self.source,out=self.source,vault_path=self.vault,
                          passphrase=PASS,pdf_redact=True)
        self.assertEqual(self.source.read_bytes(),original)

    def test_17_restore_inplace_blocked(self):
        self.mask()
        original=self.out.read_bytes()
        with self.assertRaises(ValueError):
            restore_pdf_metadata_only(self.out,self.out,self.snapshot())
        self.assertEqual(self.out.read_bytes(),original)

    def test_18_bad_snapshot_cannot_overwrite_destination(self):
        self.mask()
        self.restored.write_bytes(b'KEEP-EXISTING-DESTINATION')
        snap=self.snapshot()
        snap['info_keys'].append('Unsupported')
        with self.assertRaises(ValueError):
            restore_pdf_metadata_only(self.out,self.restored,snap)
        self.assertEqual(self.restored.read_bytes(),b'KEEP-EXISTING-DESTINATION')

    def test_19_pdf_source_security_audit_still_nonclean(self):
        self.mask()
        kinds=[f.kind for f in audit_file(self.source)]
        self.assertIn('audit:deep-audit-required',kinds)

    def test_20_metadata_cleanup_does_not_edit_source(self):
        create_pdf(self.source,metadata=True,xmp=True,link=False,attach=False)
        original=self.source.read_bytes()
        with fitz.open(self.source) as doc:
            save_pdf_without_metadata(doc,self.out)
        self.assertEqual(self.source.read_bytes(),original)
        self.assertEqual(capture_pdf_metadata(self.out)['info'],{})


if __name__=='__main__':
    unittest.main(verbosity=2)
