# -*- coding: utf-8 -*-
"""Stage 11: only synthetic DOCX revision fixtures. No network or client data."""
from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE
from lxml import etree

from pii_shield import Vault, mask_document, unmask_document
from pii_shield.documents import open_document
from pii_shield.docx_revisions import (
    W, capture_docx_deletions, scrub_docx_deletions, restore_docx_deletions,
)
from pii_shield.security_audit import audit_file

PASSWORD = 'STAGE11-SYNTHETIC-PASSWORD-ONLY-NOT-PRODUCTION'
DELETED = 'deleted.private@example.invalid'
DELETED2 = 'secondary.deleted@example.invalid'
AUTHOR = 'deleted-reviewer@example.invalid'
LINK = 'mailto:link.private@example.invalid'


def add_deleted(paragraph, value=DELETED, author=AUTHOR, num='50'):
    elem=OxmlElement('w:del')
    elem.set(qn('w:id'),num)
    elem.set(qn('w:author'),author)
    elem.set(qn('w:date'),'2024-02-05T11:30:00Z')
    run=OxmlElement('w:r')
    txt=OxmlElement('w:delText')
    txt.text=value
    run.append(txt)
    elem.append(run)
    paragraph._p.append(elem)
    return elem


def add_link(paragraph):
    rid=paragraph.part.relate_to(LINK, RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
    link=OxmlElement('w:hyperlink');link.set(qn('r:id'),rid)
    run=OxmlElement('w:r'); text=OxmlElement('w:t');text.text='ссылка'
    run.append(text);link.append(run);paragraph._p.append(link)


def create_docx(path, *, deletions=1, header=False, footer=False, link=True, unsupported=None):
    doc=Document()
    p=doc.add_paragraph('Иванов Иван Иванович, ivan.visible@example.invalid. ')
    p.runs[0].bold=True
    for k in range(deletions):
        add_deleted(p,DELETED if k%2==0 else DELETED2,num=str(50+k))
    if unsupported:
        node=OxmlElement('w:'+unsupported)
        node.set(qn('w:id'),'123')
        p._p.append(node)
    if link:
        add_link(p)
    if header:
        add_deleted(doc.sections[0].header.paragraphs[0], 'header.deleted@example.invalid',num='101')
    if footer:
        add_deleted(doc.sections[0].footer.paragraphs[0], 'footer.deleted@example.invalid',num='102')
    doc.core_properties.author='document.author@example.invalid'
    doc.save(path)


def xml_bytes(path, name='word/document.xml'):
    with ZipFile(path) as z:return z.read(name)


def deleted_elements(path, name='word/document.xml'):
    root=etree.fromstring(xml_bytes(path,name))
    return [etree.tostring(n,method='c14n') for n in root.iter(W+'del')]


def edit_xml(src,dst,modifier,name='word/document.xml'):
    with ZipFile(src) as z, ZipFile(dst,'w') as out:
        for info in z.infolist():
            data=z.read(info)
            if info.filename==name:
                root=etree.fromstring(data)
                modifier(root)
                data=etree.tostring(root,xml_declaration=True,encoding='utf-8')
            out.writestr(info,data)


class RevisionRegression(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='stage11_synthetic_')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.source=self.root/'source.docx'
        self.masked=self.root/'masked.docx'
        self.vault=self.root/'vault.json'
        self.restored=self.root/'restored.docx'
        create_docx(self.source)

    def mask(self):
        return mask_document(self.source,out=self.masked,vault_path=self.vault,passphrase=PASSWORD)

    def restore(self,source=None,output=None,mode='sequential'):
        return unmask_document(source or self.masked,self.vault,out=output or self.restored,
                               mode=mode,passphrase=PASSWORD)

    def test_01_source_untouched(self):
        digest=hashlib.sha256(self.source.read_bytes()).digest()
        self.mask()
        self.assertEqual(digest,hashlib.sha256(self.source.read_bytes()).digest())

    def test_02_deleted_content_not_in_export(self):
        self.mask()
        self.assertNotIn(DELETED.encode(),xml_bytes(self.masked))
        self.assertFalse(deleted_elements(self.masked))

    def test_03_deleted_author_not_in_export(self):
        self.mask()
        self.assertNotIn(AUTHOR.encode(),xml_bytes(self.masked))

    def test_04_bookmark_token_present_no_secrets(self):
        self.mask()
        raw=xml_bytes(self.masked)
        self.assertIn(b'PIIREV_',raw)
        self.assertNotIn(DELETED.encode(),raw)

    def test_05_original_deletion_restored_exact(self):
        before=deleted_elements(self.source)
        self.mask()
        restored,unknown=self.restore()
        self.assertEqual(unknown,[])
        self.assertEqual(deleted_elements(restored),before)

    def test_06_deleted_author_restored_exact(self):
        self.mask(); restored,_=self.restore()
        self.assertIn(AUTHOR.encode(),xml_bytes(restored))
        self.assertNotIn(b'PIIREV_',xml_bytes(restored))

    def test_07_two_deletions_roundtrip(self):
        create_docx(self.source,deletions=2)
        before=deleted_elements(self.source)
        self.mask();self.restore()
        self.assertEqual(deleted_elements(self.restored),before)

    def test_08_header_revisions_roundtrip(self):
        create_docx(self.source,header=True)
        with ZipFile(self.source) as z:
            header=next(n for n in z.namelist() if n.startswith('word/header') and n.endswith('.xml'))
        before=deleted_elements(self.source,header)
        self.mask()
        self.assertFalse(deleted_elements(self.masked,header))
        self.restore()
        self.assertEqual(deleted_elements(self.restored,header),before)

    def test_09_footer_revisions_roundtrip(self):
        create_docx(self.source,footer=True)
        with ZipFile(self.source) as z:
            footer=next(n for n in z.namelist() if n.startswith('word/footer') and n.endswith('.xml'))
        before=deleted_elements(self.source,footer)
        self.mask(); self.restore()
        self.assertFalse(deleted_elements(self.masked,footer))
        self.assertEqual(deleted_elements(self.restored,footer),before)

    def test_10_visible_text_restore(self):
        self.mask(); self.restore()
        self.assertEqual(open_document(self.source).read_units(),open_document(self.restored).read_units())

    def test_11_font_and_author_property_restored(self):
        self.mask(); self.restore()
        self.assertTrue(Document(self.restored).paragraphs[0].runs[0].bold)
        self.assertEqual(Document(self.restored).core_properties.author,
                         Document(self.source).core_properties.author)

    def test_12_links_restored(self):
        self.mask(); self.restore()
        self.assertNotIn(LINK.encode(),xml_bytes(self.masked,'word/_rels/document.xml.rels'))
        self.assertIn(LINK.encode(),xml_bytes(self.restored,'word/_rels/document.xml.rels'))

    def test_13_secrets_only_in_encrypted_vault(self):
        self.mask()
        raw=self.vault.read_bytes()
        self.assertNotIn(DELETED.encode(),raw)
        self.assertNotIn(AUTHOR.encode(),raw)
        self.assertIn(b'"encrypted": true',raw)
        snapshot=Vault.load(self.vault,PASSWORD).meta['docx_deletions_v1']
        self.assertEqual(len(snapshot['deletions']),1)

    def test_14_canonical_does_not_restore_deleted_source(self):
        self.mask(); self.restore(mode='canonical')
        self.assertNotIn(DELETED.encode(),xml_bytes(self.restored))

    def test_15_document_without_deletions_supported(self):
        create_docx(self.source,deletions=0)
        self.mask();self.restore()
        self.assertFalse(deleted_elements(self.restored))

    def test_16_deleted_markers_missing_restore_blocked(self):
        self.mask()
        tampered=self.root/'tampered.docx'
        def modify(root):
            bookmark=next(root.iter(W+'bookmarkStart'))
            bookmark.getparent().remove(bookmark)
        edit_xml(self.masked,tampered,modify)
        self.restored.write_bytes(b'DO-NOT-REPLACE')
        with self.assertRaises(ValueError):self.restore(tampered)
        self.assertEqual(self.restored.read_bytes(),b'DO-NOT-REPLACE')

    def test_17_mismatched_bookmark_id_blocked(self):
        self.mask()
        tampered=self.root/'tampered.docx'
        def modify(root):next(root.iter(W+'bookmarkEnd')).set(W+'id','999999')
        edit_xml(self.masked,tampered,modify)
        with self.assertRaises(ValueError):self.restore(tampered)
        self.assertFalse(self.restored.exists())

    def test_18_added_untracked_bookmark_blocked(self):
        self.mask()
        tampered=self.root/'tampered.docx'
        def modify(root):
            p=next(root.iter(W+'p'))
            x=etree.Element(W+'bookmarkStart');x.set(W+'id','777');x.set(W+'name','PIIREV_000000000000000000000000')
            p.append(x)
        edit_xml(self.masked,tampered,modify)
        with self.assertRaises(ValueError):self.restore(tampered)

    def test_19_unexpected_raw_deleted_text_in_returned_doc_blocked(self):
        self.mask()
        tampered=self.root/'tampered.docx'
        def modify(root):
            p=next(root.iter(W+'p'))
            node=etree.Element(W+'del')
            run=etree.SubElement(node,W+'r')
            text=etree.SubElement(run,W+'delText');text.text='unknown.secret@example.invalid'
            p.append(node)
        edit_xml(self.masked,tampered,modify)
        with self.assertRaises(ValueError):self.restore(tampered)

    def test_20_unsupported_insertion_blocks_export(self):
        create_docx(self.source,unsupported='ins')
        with self.assertRaisesRegex(ValueError,'неподдерживаемую'):
            self.mask()
        self.assertFalse(self.masked.exists())

    def test_21_unsupported_moved_text_blocks_export(self):
        create_docx(self.source,unsupported='moveFrom')
        with self.assertRaisesRegex(ValueError,'неподдерживаемую'):
            self.mask()
        self.assertFalse(self.masked.exists())

    def test_22_no_export_on_mismatched_vault_snapshot(self):
        self.mask()
        snapshot=capture_docx_deletions(self.source)
        snapshot['deletions'][0]['sha256']='0'*64
        target=self.root/'bad.docx'
        with self.assertRaises(ValueError):scrub_docx_deletions(self.source,target,snapshot)
        self.assertFalse(target.exists())

    def test_23_corrupt_zip_preserves_destination(self):
        bad=self.root/'bad.docx';bad.write_bytes(b'not an OPC document')
        dst=self.root/'existing.docx';dst.write_bytes(b'PRESERVE')
        with self.assertRaises(Exception):
            scrub_docx_deletions(bad,dst,{'schema':1,'deletions':[]})
        self.assertEqual(dst.read_bytes(),b'PRESERVE')

    def test_24_masked_docx_still_not_clean(self):
        report=self.mask()
        self.assertFalse(report.clean)
        self.assertIn('deep-audit-required',str(audit_file(report.masked_path)))

    def test_25_openable_with_python_docx(self):
        self.mask(); self.restore()
        self.assertTrue(Document(self.masked).paragraphs)
        self.assertTrue(Document(self.restored).paragraphs)

    def test_26_input_path_not_overwritten(self):
        before=self.source.read_bytes()
        with self.assertRaisesRegex(ValueError,'перезаписывать'):
            mask_document(self.source,out=self.source,vault_path=self.vault,passphrase=PASSWORD)
        self.assertEqual(self.source.read_bytes(),before)

    def test_27_direct_snapshot_and_scrub_roundtrip(self):
        snapshot=capture_docx_deletions(self.source)
        scrubbed=self.root/'direct.docx'
        restored=self.root/'direct-restore.docx'
        scrub_docx_deletions(self.source,scrubbed,snapshot)
        restore_docx_deletions(scrubbed,restored,snapshot)
        self.assertEqual(deleted_elements(restored),deleted_elements(self.source))


if __name__=='__main__':
    unittest.main(verbosity=2)
