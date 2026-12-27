# -*- coding: utf-8 -*-
"""Stage 18. Synthetic DOCX footnote/endnote quarantine regressions."""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile, ZIP_DEFLATED

from docx import Document
from pii_shield import mask_document, unmask_document
from pii_shield.docx_notes import (
    capture_docx_notes, scrub_docx_notes, restore_docx_notes,
)
from pii_shield.vault import Vault
import stage15_extended_security_audit as audit

PASSWORD = 'STAGE18-SYNTHETIC-ONLY-SECRET'
MARKER = 'STAGE18_SYNTHETIC_FOOTNOTE_CANARY@example.invalid'


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def change_part(path, part, transform):
    tmp = path.with_name('change_' + path.name)
    with ZipFile(path) as src, ZipFile(tmp, 'w') as dst:
        for item in src.infolist():
            content = src.read(item)
            dst.writestr(item, transform(content) if item.filename == part else content)
    tmp.replace(path)


class FootnoteTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='stage18_synthetic_')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / 'source.docx'
        self.out = self.root / 'masked.docx'
        self.vault = self.root / 'vault.json'
        audit._make_docx(self.source, visible_email=True)

    def inject(self, kind, text=MARKER):
        audit._add_docx_footnotes(self.source, text, kind)

    def mask(self):
        return mask_document(self.source, out=self.out, vault_path=self.vault, passphrase=PASSWORD)

    def test_01_footnotes_canary_removed(self):
        self.inject('footnotes')
        self.mask()
        with ZipFile(self.out) as z:
            self.assertNotIn(MARKER.encode(), z.read('word/footnotes.xml'))
            self.assertIn('Сноска обезличена'.encode(), z.read('word/footnotes.xml'))

    def test_02_endnotes_canary_removed(self):
        self.inject('endnotes')
        self.mask()
        with ZipFile(self.out) as z:
            self.assertNotIn(MARKER.encode(), z.read('word/endnotes.xml'))
            self.assertIn('Концевая сноска обезличена'.encode(), z.read('word/endnotes.xml'))

    def test_03_source_unchanged(self):
        self.inject('footnotes')
        before = digest(self.source)
        self.mask()
        self.assertEqual(before, digest(self.source))

    def test_04_vault_encrypted(self):
        self.inject('footnotes')
        self.mask()
        self.assertNotIn(MARKER.encode(), self.vault.read_bytes())
        self.assertTrue(Vault.load(self.vault, PASSWORD).meta['docx_notes_v1']['parts'])

    def test_05_footnotes_xml_roundtrip(self):
        self.inject('footnotes')
        before = ZipFile(self.source).read('word/footnotes.xml')
        self.mask()
        final, unknown = unmask_document(self.out, self.vault,
                                         out=self.root/'restored.docx', passphrase=PASSWORD)
        self.assertFalse(unknown)
        self.assertEqual(before, ZipFile(final).read('word/footnotes.xml'))
        self.assertEqual(Document(self.source).paragraphs[0].text, Document(final).paragraphs[0].text)

    def test_06_endnotes_xml_roundtrip(self):
        self.inject('endnotes')
        before = ZipFile(self.source).read('word/endnotes.xml')
        self.mask()
        final, unknown = unmask_document(self.out, self.vault,
                                         out=self.root/'restored.docx', passphrase=PASSWORD)
        self.assertFalse(unknown)
        self.assertEqual(before, ZipFile(final).read('word/endnotes.xml'))

    def test_07_no_notes_roundtrip(self):
        report = self.mask()
        self.assertFalse(report.clean)
        self.assertEqual(report.vault.meta['docx_notes_v1'], {'schema':1,'parts':{}})
        final,_ = unmask_document(self.out, self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        self.assertEqual(Document(final).paragraphs[0].text, Document(self.source).paragraphs[0].text)

    def test_08_gate_stays_blocked(self):
        self.inject('footnotes')
        self.assertFalse(self.mask().clean)

    def test_09_corrupted_digest_rejected(self):
        self.inject('footnotes')
        snap = capture_docx_notes(self.source)
        snap['parts']['footnotes']['sha256'] = '0'*64
        with self.assertRaises(ValueError):
            scrub_docx_notes(self.source, self.root/'bad.docx',snap)
        self.assertFalse((self.root/'bad.docx').exists())

    def test_10_changed_neutral_content_blocks_restore(self):
        self.inject('footnotes')
        self.mask()
        change_part(self.out,'word/footnotes.xml',lambda b:b.replace('Сноска обезличена'.encode(),b'CHANGED'))
        with self.assertRaises(ValueError):
            unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        self.assertFalse((self.root/'restored.docx').exists())

    def test_11_modified_note_id_blocks_restore(self):
        self.inject('endnotes')
        self.mask()
        change_part(self.out,'word/endnotes.xml',lambda b:b.replace(b'"2"',b'"3"'))
        with self.assertRaises(ValueError):
            unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)

    def test_12_notes_relationships_rejected(self):
        self.inject('footnotes')
        with ZipFile(self.source,'a',ZIP_DEFLATED) as z:
            z.writestr('word/_rels/footnotes.xml.rels', b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>')
        with self.assertRaises(ValueError): self.mask()
        self.assertFalse(self.out.exists())

    def test_13_additional_note_part_rejected(self):
        with ZipFile(self.source,'a',ZIP_DEFLATED) as z:
            z.writestr('word/footnotes_custom.xml',b'<other/>')
        with self.assertRaises(ValueError): self.mask()

    def test_14_nonstandard_tracked_notes_rejected(self):
        self.inject('footnotes')
        change_part(self.source,'word/footnotes.xml',lambda b:b.replace(b'<w:p>',b'<w:p><w:ins w:id="4"><w:r><w:t>sample</w:t></w:r></w:ins>'))
        with self.assertRaises(ValueError): self.mask()

    def test_15_entity_declaration_rejected(self):
        self.inject('footnotes')
        change_part(self.source,'word/footnotes.xml',lambda b:b.replace(b'<w:footnotes',b'<!DOCTYPE w:footnotes [<!ENTITY x "private">]><w:footnotes',1))
        with self.assertRaises(ValueError): self.mask()

    def test_16_same_path_refused(self):
        self.inject('footnotes')
        snap = capture_docx_notes(self.source)
        with self.assertRaises(ValueError): scrub_docx_notes(self.source,self.source,snap)

    def test_17_wrong_vault_refused(self):
        self.inject('footnotes')
        self.mask()
        original_vault = self.root/'vault-a.json'
        self.vault.rename(original_vault)
        self.out.rename(self.root/'masked-a.docx')
        self.vault = self.root/'vault-b.json'
        self.out = self.root/'masked-b.docx'
        self.mask()
        with self.assertRaises(ValueError):
            unmask_document(self.root/'masked-a.docx',self.vault,
                            out=self.root/'bad.docx',passphrase=PASSWORD)
        self.assertFalse((self.root/'bad.docx').exists())

    def test_18_snapshot_missing_part_refused(self):
        self.inject('endnotes')
        snap = capture_docx_notes(self.source)
        snap['parts'] = {}
        with self.assertRaises(ValueError): scrub_docx_notes(self.source,self.root/'bad.docx',snap)

    def test_19_existing_destination_untouched_on_error(self):
        self.inject('footnotes')
        snap = capture_docx_notes(self.source)
        snap['parts']['footnotes']['xml']='!brokenbase64'
        target = self.root/'dest.docx'
        target.write_bytes(b'DO-NOT-OVERWRITE')
        with self.assertRaises(ValueError): scrub_docx_notes(self.source,target,snap)
        self.assertEqual(target.read_bytes(),b'DO-NOT-OVERWRITE')

    def test_20_plain_email_visible_roundtrip(self):
        self.inject('endnotes')
        self.mask()
        final,_ = unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        self.assertEqual(Document(final).paragraphs[-1].text,Document(self.source).paragraphs[-1].text)


    def test_21_both_footnotes_and_endnotes_roundtrip(self):
        import xml.etree.ElementTree as ET
        self.inject('footnotes', 'SYNTHETIC-FOOTNOTE-ONE')
        self.inject('endnotes', 'SYNTHETIC-ENDNOTE-TWO')
        relations = 'word/_rels/document.xml.rels'
        with ZipFile(self.source) as z:
            root = ET.fromstring(z.read(relations))
        for node in root:
            if node.get('Type', '').endswith('/endnotes'):
                node.set('Id', 'rIdStage18Endnotes')
        audit._patch_zip(self.source,updates={relations:ET.tostring(root,encoding='utf-8',xml_declaration=True)})
        originals = {kind: ZipFile(self.source).read(f'word/{kind}.xml')
                     for kind in ('footnotes','endnotes')}
        self.mask()
        with ZipFile(self.out) as z:
            self.assertNotIn(b'SYNTHETIC-FOOTNOTE-ONE',z.read('word/footnotes.xml'))
            self.assertNotIn(b'SYNTHETIC-ENDNOTE-TWO',z.read('word/endnotes.xml'))
        restored,_=unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        with ZipFile(restored) as z:
            for kind, raw in originals.items():self.assertEqual(z.read(f'word/{kind}.xml'),raw)

    def test_22_separator_notes_do_not_leak_text(self):
        self.inject('footnotes')
        def append_separator(raw):
            return raw.replace(b'</w:footnotes>',
                 b'<w:footnote w:id="-1" w:type="separator"><w:p><w:r>'
                 b'<w:t>SYNTHETIC-SEPARATOR-SECRET</w:t></w:r></w:p></w:footnote></w:footnotes>')
        change_part(self.source,'word/footnotes.xml',append_separator)
        original=ZipFile(self.source).read('word/footnotes.xml')
        self.mask()
        with ZipFile(self.out) as z:
            payload=z.read('word/footnotes.xml')
            self.assertNotIn(b'SYNTHETIC-SEPARATOR-SECRET',payload)
            self.assertIn(b'separator',payload)
        restored,_=unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        self.assertEqual(ZipFile(restored).read('word/footnotes.xml'),original)


if __name__=='__main__':unittest.main(verbosity=2)
