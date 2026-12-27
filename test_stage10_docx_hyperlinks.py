# -*- coding: utf-8 -*-
"""Stage 10 synthetic-only DOCX hyperlink anonymization regression tests."""
from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE

from pii_shield import Vault, mask_document, unmask_document
from pii_shield.documents import open_document
from pii_shield.docx_hyperlinks import (capture_docx_hyperlinks,
                                       scrub_docx_hyperlinks, restore_docx_hyperlinks)
from pii_shield.security_audit import audit_file

PASSWORD = 'STAGE-10-SYNTHETIC-PASSWORD-NOT-A-SECRET'
SECRET = 'https://person-secret.example.test/private?mail=secret-user@example.test'
SECRET2 = 'mailto:another-secret@example.test'
SAFE = b'pii-redacted.invalid/link/'


def add_hyperlink(p, target, text='Текст ссылки'):
    rid = p.part.relate_to(target, RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
    node = OxmlElement('w:hyperlink'); node.set(qn('r:id'), rid)
    run = OxmlElement('w:r'); t = OxmlElement('w:t'); t.text = text
    run.append(t); node.append(run); p._p.append(node)
    return rid


def make_docx(path: Path, targets=(SECRET,), header=False, footer=False):
    doc = Document()
    p = doc.add_paragraph('Сотрудник Иванов Иван Иванович. Пишите на ivan@example.test. ')
    p.runs[0].bold = True
    for target in targets:
        add_hyperlink(p, target)
    if header:
        add_hyperlink(doc.sections[0].header.paragraphs[0], SECRET2, 'Ссылка колонтитула')
    if footer:
        add_hyperlink(doc.sections[0].footer.paragraphs[0], SECRET2, 'Ссылка подвала')
    doc.core_properties.author = 'synthetic-author@example.test'
    doc.save(path)


def rel_targets(path):
    links = {}
    with ZipFile(path) as z:
        for name in z.namelist():
            if name.endswith('.rels'):
                root = ET.fromstring(z.read(name))
                for rel in root:
                    if rel.get('Type', '').endswith('/hyperlink') and rel.get('TargetMode') == 'External':
                        links[(name.lower(), rel.get('Id'))] = rel.get('Target')
    return links


class Stage10DocxHyperlinks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='stage10_synthetic_')
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.src = self.folder/'original.docx'
        make_docx(self.src)

    def mask(self):
        return mask_document(self.src, out=self.folder/'masked.docx',
                             vault_path=self.folder/'vault.json', passphrase=PASSWORD)

    def restore(self, masked=None, destination=None, mode='sequential'):
        return unmask_document(masked or self.folder/'masked.docx',
                               self.folder/'vault.json', out=destination or self.folder/'restored.docx',
                               mode=mode, passphrase=PASSWORD)

    def test_01_source_not_modified(self):
        before = hashlib.sha256(self.src.read_bytes()).digest()
        self.mask()
        self.assertEqual(before, hashlib.sha256(self.src.read_bytes()).digest())

    def test_02_original_link_removed_from_export(self):
        r = self.mask()
        with ZipFile(r.masked_path) as z:
            rels = b''.join(z.read(n) for n in z.namelist() if n.endswith('.rels'))
        self.assertNotIn(SECRET.encode(), rels)
        self.assertIn(SAFE, rels)

    def test_03_link_relationship_id_preserved(self):
        r=self.mask()
        self.assertEqual(set(rel_targets(self.src)), set(rel_targets(r.masked_path)))

    def test_04_two_different_links_get_distinct_pseudonyms(self):
        make_docx(self.src, (SECRET, SECRET2))
        urls=set(rel_targets(self.mask().masked_path).values())
        self.assertEqual(len(urls), 2)
        self.assertTrue(all(u.startswith('https://pii-redacted.invalid/link/') for u in urls))

    def test_05_identical_targets_get_same_placeholder(self):
        make_docx(self.src, (SECRET, SECRET))
        r=self.mask()
        self.assertEqual(len(set(rel_targets(r.masked_path).values())), 1)

    def test_06_header_hyperlink_sanitized(self):
        make_docx(self.src, (SECRET,), header=True)
        r=self.mask()
        self.assertEqual(len(rel_targets(r.masked_path)), 2)
        self.assertNotIn(SECRET2, rel_targets(r.masked_path).values())

    def test_07_footer_hyperlink_sanitized(self):
        make_docx(self.src, (SECRET,), footer=True)
        r=self.mask()
        self.assertEqual(len(rel_targets(r.masked_path)), 2)
        self.assertNotIn(SECRET2, rel_targets(r.masked_path).values())

    def test_08_sequential_restores_exact_targets(self):
        r=self.mask()
        restored,unknown=self.restore()
        self.assertFalse(unknown)
        self.assertEqual(rel_targets(restored), rel_targets(self.src))

    def test_09_sequential_restores_multiple_parts(self):
        make_docx(self.src,(SECRET,SECRET2),header=True, footer=True)
        self.mask()
        restored,_=self.restore()
        self.assertEqual(rel_targets(restored),rel_targets(self.src))

    def test_10_sequential_restores_text_units(self):
        self.mask()
        restored,_=self.restore()
        self.assertEqual(open_document(restored).read_units(),open_document(self.src).read_units())

    def test_11_sequential_restores_docx_properties(self):
        self.mask(); restored,_=self.restore()
        self.assertEqual(Document(restored).core_properties.author,
                         Document(self.src).core_properties.author)

    def test_12_original_urls_only_in_encrypted_vault(self):
        r=self.mask()
        raw=r.vault_path.read_bytes()
        self.assertNotIn(SECRET.encode(),raw)
        self.assertIn(b'"encrypted": true',raw)
        snapshot=Vault.load(r.vault_path,PASSWORD).meta['docx_hyperlinks_v1']
        self.assertEqual(snapshot['links'][0]['original'], SECRET)

    def test_13_canonical_never_restores_original_targets(self):
        self.mask()
        restored,_=self.restore(mode='canonical')
        self.assertNotIn(SECRET, rel_targets(restored).values())
        self.assertIn('pii-redacted.invalid', str(rel_targets(restored)))

    def test_14_unexpected_link_change_blocks_restore_without_overwrite(self):
        self.mask()
        edited_file=self.folder/'edited.docx'
        with ZipFile(self.folder/'masked.docx') as original, ZipFile(edited_file, 'w') as out:
            for entry in original.infolist():
                data=original.read(entry)
                if entry.filename == 'word/_rels/document.xml.rels':
                    root=ET.fromstring(data)
                    for rel in root:
                        if rel.get('Type', '').endswith('/hyperlink'):
                            rel.set('Target','https://edited.example.test/changed')
                            break
                    data=ET.tostring(root, encoding='utf-8', xml_declaration=True)
                out.writestr(entry,data)
        dest=self.folder/'restored.docx';dest.write_bytes(b'UNCHANGED')
        with self.assertRaisesRegex(ValueError, 'изменилась'):
            self.restore(edited_file,dest)
        self.assertEqual(dest.read_bytes(), b'UNCHANGED')

    def test_15_new_untracked_link_blocks_restore(self):
        self.mask()
        edited=Document(self.folder/'masked.docx')
        add_hyperlink(edited.paragraphs[0],'https://unknown.example.test')
        edited_file=self.folder/'edited.docx';edited.save(edited_file)
        with self.assertRaisesRegex(ValueError, 'без записи'):
            self.restore(edited_file)
        self.assertFalse((self.folder/'restored.docx').exists())

    def test_16_invalid_archive_does_not_clobber_destination(self):
        bad=self.folder/'bad.docx'; bad.write_bytes(b'broken ZIP')
        dest=self.folder/'existing.docx';dest.write_bytes(b'ORIGINAL')
        with self.assertRaises(Exception):
            capture_docx_hyperlinks(bad)
        with self.assertRaises(Exception):
            scrub_docx_hyperlinks(bad,dest,{'schema':1,'links':[]})
        self.assertEqual(dest.read_bytes(),b'ORIGINAL')

    def test_17_no_hyperlinks_still_works(self):
        make_docx(self.src,())
        r=self.mask()
        self.assertEqual(rel_targets(r.masked_path),{})
        restored,_=self.restore()
        self.assertEqual(rel_targets(restored),{})

    def test_18_audit_remains_fail_closed(self):
        r=self.mask()
        self.assertFalse(r.clean)
        self.assertIn('deep-audit-required', str(audit_file(r.masked_path)))

    def test_19_docx_is_valid_for_python_docx(self):
        r=self.mask()
        self.assertEqual(len(Document(r.masked_path).paragraphs),1)
        self.assertTrue(Document(r.masked_path).paragraphs[0].runs[0].bold)

    def test_20_source_path_must_not_be_overwritten(self):
        original=self.src.read_bytes()
        with self.assertRaisesRegex(ValueError,'перезаписывать'):
            mask_document(self.src, out=self.src, vault_path=self.folder/'vault.json',passphrase=PASSWORD)
        self.assertEqual(self.src.read_bytes(),original)

    def test_21_missing_one_source_relationship_is_fail_closed(self):
        self.mask()
        snap=capture_docx_hyperlinks(self.src)
        bad = {'schema':1,'links': []}
        dest=self.folder/'bad-export.docx'
        with self.assertRaisesRegex(ValueError,'без записи'):
            scrub_docx_hyperlinks(self.folder/'masked.docx',dest,bad)
        self.assertFalse(dest.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
