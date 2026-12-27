# -*- coding: utf-8 -*-
"""Synthetic-only regression tests for reversible DOCX comment quarantine."""
from __future__ import annotations

import base64
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile, ZIP_DEFLATED

from docx import Document
from pii_shield import mask_document, unmask_document
from pii_shield.docx_comments import (
    capture_docx_comments, scrub_docx_comments, restore_docx_comments,
    PLACEHOLDER,
)
from pii_shield.vault import Vault
import stage15_extended_security_audit as audit

PASSWORD='STAGE17-SYNTHETIC-ONLY-PASSWORD'
ORIGINAL='STAGE17_SYNTHETIC_CONFIDENTIAL_COMMENT@example.invalid'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def rewrite_part(path, name, function):
    temp=path.with_name('tmp_'+path.name)
    with ZipFile(path) as src, ZipFile(temp,'w') as dst:
        for item in src.infolist():
            payload=src.read(item)
            if item.filename==name:
                payload=function(payload)
            dst.writestr(item,payload)
    temp.replace(path)


def make_comment(path, *, with_anchor=False):
    audit._make_docx(path, visible_email=True)
    audit._add_docx_comments(path, ORIGINAL)
    if with_anchor:
        frag=(f'<w:p xmlns:w="{audit.W}"><w:commentRangeStart w:id="0"/>'
              '<w:r><w:t>Текст с комментарием</w:t></w:r>'
              '<w:commentRangeEnd w:id="0"/><w:r><w:commentReference w:id="0"/></w:r></w:p>').encode()
        audit._append_xml_to_docx(path,'body',frag)


class Stage17DocxComments(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='stage17_synthetic_')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.src=self.root/'source.docx'
        self.out=self.root/'masked.docx'
        self.vault=self.root/'vault.json'
        make_comment(self.src)

    def mask(self):
        return mask_document(self.src,out=self.out,vault_path=self.vault,passphrase=PASSWORD)

    def test_01_comment_content_physically_gone(self):
        result=self.mask()
        with ZipFile(result.masked_path) as z:
            self.assertNotIn(ORIGINAL.encode(),z.read('word/comments.xml'))
            self.assertIn(PLACEHOLDER.encode(),z.read('word/comments.xml'))

    def test_02_author_and_date_removed(self):
        result=self.mask()
        with ZipFile(result.masked_path) as z:
            payload=z.read('word/comments.xml')
        self.assertNotIn(b'Synthetic',payload)
        self.assertNotIn(b'w:author=',payload)
        self.assertNotIn(b'w:initials=',payload)

    def test_03_source_is_unchanged(self):
        before=sha(self.src)
        self.mask()
        self.assertEqual(before,sha(self.src))

    def test_04_comments_original_only_in_encrypted_vault(self):
        self.mask()
        raw=self.vault.read_bytes()
        self.assertNotIn(ORIGINAL.encode(),raw)
        self.assertTrue(Vault.load(self.vault,PASSWORD).meta['docx_comments_v1']['present'])

    def test_05_comment_xml_sequential_roundtrip(self):
        self.mask()
        original=ZipFile(self.src).read('word/comments.xml')
        restored,unk=unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        self.assertFalse(unk)
        with ZipFile(restored) as z:
            self.assertEqual(z.read('word/comments.xml'),original)
        self.assertEqual(Document(self.src).paragraphs[0].text,Document(restored).paragraphs[0].text)

    def test_06_normal_word_comment_markers_survive(self):
        make_comment(self.src,with_anchor=True)
        self.mask()
        with ZipFile(self.out) as z:
            xml=z.read('word/document.xml')
        self.assertIn(b'commentRangeStart',xml)
        self.assertIn(b'commentReference',xml)
        restored,_=unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        with ZipFile(restored) as z:
            self.assertIn(b'commentRangeEnd',z.read('word/document.xml'))

    def test_07_docx_still_not_approved_for_export(self):
        self.assertFalse(self.mask().clean)

    def test_08_without_comments_roundtrip(self):
        audit._make_docx(self.src)
        result=self.mask()
        self.assertEqual(result.vault.meta['docx_comments_v1'],{'schema':1,'present':False})
        restored,_=unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        self.assertEqual(Document(restored).paragraphs[0].text,Document(self.src).paragraphs[0].text)

    def test_09_corrupted_snapshot_digest_refused(self):
        snapshot=capture_docx_comments(self.src)
        snapshot['sha256']='0'*64
        with self.assertRaises(ValueError):
            scrub_docx_comments(self.src,self.root/'bad.docx',snapshot)
        self.assertFalse((self.root/'bad.docx').exists())

    def test_10_modified_placeholder_blocks_restoration(self):
        self.mask()
        rewrite_part(self.out,'word/comments.xml',lambda x:x.replace(PLACEHOLDER.encode(),b'CHANGE'))
        target=self.root/'restored.docx'
        with self.assertRaises(ValueError):
            unmask_document(self.out,self.vault,out=target,passphrase=PASSWORD)
        self.assertFalse(target.exists())

    def test_11_modified_comment_identifier_blocks_restore(self):
        self.mask()
        rewrite_part(self.out,'word/comments.xml',lambda x:x.replace(b'"0"',b'"999"'))
        with self.assertRaises(ValueError):
            unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)

    def test_12_comment_relations_are_refused(self):
        with ZipFile(self.src,'a',ZIP_DEFLATED) as z:
            z.writestr('word/_rels/comments.xml.rels',b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>')
        with self.assertRaises(ValueError):
            self.mask()
        self.assertFalse(self.out.exists())

    def test_13_extra_threaded_comments_refused(self):
        with ZipFile(self.src,'a',ZIP_DEFLATED) as z:
            z.writestr('word/commentsExtended.xml',b'<test/>')
        with self.assertRaises(ValueError):
            self.mask()
        self.assertFalse(self.out.exists())

    def test_14_revisions_inside_comments_refused(self):
        def inject(payload):
            return payload.replace(b'<w:p>',b'<w:p><w:ins w:id="1"><w:r><w:t>test</w:t></w:r></w:ins>')
        rewrite_part(self.src,'word/comments.xml',inject)
        with self.assertRaises(ValueError):
            self.mask()

    def test_15_entity_declarations_refused(self):
        rewrite_part(self.src,'word/comments.xml',lambda x:b'<!DOCTYPE comments [<!ENTITY xx "secret">]>'+x)
        with self.assertRaises(ValueError):
            self.mask()

    def test_16_source_destination_same_path_refused(self):
        snapshot=capture_docx_comments(self.src)
        before=sha(self.src)
        with self.assertRaises(ValueError):
            scrub_docx_comments(self.src,self.src,snapshot)
        self.assertEqual(before,sha(self.src))

    def test_17_unsafe_snapshots_cannot_clobber_existing_file(self):
        target=self.root/'existing.docx';target.write_bytes(b'original bytes')
        with self.assertRaises(ValueError):
            restore_docx_comments(self.src,target,{'schema':1,'present':True,'xml':'not base64'})
        self.assertEqual(target.read_bytes(),b'original bytes')

    def test_19_vault_of_another_document_cannot_restore_comments(self):
        # Same comment IDs but different origin: must fail, not silently graft
        # the other document's private author and comment text.
        other=self.root/'other.docx'
        make_comment(other)
        other_vault=self.root/'other.vault.json'
        other_export=self.root/'other.masked.docx'
        mask_document(other,out=other_export,vault_path=other_vault,passphrase=PASSWORD)
        self.mask()
        destination=self.root/'wrong_vault_restoration.docx'
        with self.assertRaises(ValueError):
            unmask_document(self.out,other_vault,out=destination,passphrase=PASSWORD)
        self.assertFalse(destination.exists())

    def test_18_existing_docs_hyperlinks_metadata_and_text_roundtrip(self):
        from docx.opc.constants import RELATIONSHIP_TYPE
        d=Document(str(self.src))
        d.core_properties.author='stage17-author@example.invalid'
        d.paragraphs[0].add_run(' Email: test@example.invalid')
        rid=d.paragraphs[0].part.relate_to('mailto:stage17-link@example.invalid',RELATIONSHIP_TYPE.HYPERLINK,is_external=True)
        d.save(self.src)
        result=self.mask()
        with ZipFile(result.masked_path) as z:
            raw=b'\n'.join(z.read(n) for n in z.namelist() if n.endswith(('.rels','.xml')))
        self.assertNotIn(b'stage17-author@example.invalid',raw)
        self.assertNotIn(b'stage17-link@example.invalid',raw)
        self.assertNotIn(ORIGINAL.encode(),raw)
        restored,_=unmask_document(self.out,self.vault,out=self.root/'restored.docx',passphrase=PASSWORD)
        with ZipFile(restored) as z:
            self.assertEqual(z.read('word/comments.xml'),ZipFile(self.src).read('word/comments.xml'))
        self.assertEqual(Document(restored).core_properties.author,'stage17-author@example.invalid')


if __name__=='__main__':
    unittest.main(verbosity=2)
