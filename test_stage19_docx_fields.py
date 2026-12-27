# -*- coding: utf-8 -*-
"""Stage 19 synthetic DOCX field code quarantine and round-trip tests."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile
from lxml import etree
from docx import Document
from pii_shield.docx_fields import capture_docx_fields, scrub_docx_fields, restore_docx_fields, W, W_NS, ATTR_INSTR
from pii_shield.pipeline import mask_document, unmask_document
from pii_shield.vault import Vault

PASS='synthetic-stage19-secret'
P='synthetic-strong-test-password'


def mkfile(p: Path, *, codes=None, simple=False, header=False, footer=False, body='Основной текст.', bold=False):
    d=Document();run=d.add_paragraph().add_run(body);run.bold=bool(bold)
    if header: d.sections[0].header.paragraphs[0].text='Шапка'
    if footer: d.sections[0].footer.paragraphs[0].text='Низ'
    d.save(str(p))
    if codes is None: codes=[' HYPERLINK "mailto:secret-stage19@example.invalid" ']
    changes={}
    for part, values in ([('word/document.xml', codes)] +
                         ([('word/header1.xml',[' MERGEFIELD "secret-in-header" '])] if header else []) +
                         ([('word/footer1.xml',[' DATE "secret-in-footer" '])] if footer else [])):
        with ZipFile(p) as z:
            root=etree.fromstring(z.read(part))
        container=root.find('.//' + W + 'body')
        if container is None: container=root
        for value in values:
            par=etree.Element(W+'p')
            run=etree.SubElement(par,W+'r')
            instr=etree.SubElement(run,W+'instrText')
            instr.set('{http://www.w3.org/XML/1998/namespace}space','preserve')
            instr.text=value
            container.append(par)
        if simple:
            par=etree.Element(W+'p')
            fld=etree.SubElement(par,W+'fldSimple')
            fld.set(ATTR_INSTR,' HYPERLINK "https://secret-stage19.invalid/path" ')
            run=etree.SubElement(fld,W+'r')
            etree.SubElement(run,W+'t').text='Публичный текст'
            container.append(par)
        changes[part]=etree.tostring(root,encoding='utf-8',xml_declaration=True)
    rewritezip(p,changes)


def rewritezip(p: Path, replacements: dict[str,bytes], extra=None):
    x=p.with_name('rebuilt.docx')
    with ZipFile(p) as src, ZipFile(x,'w') as dest:
        for info in src.infolist(): dest.writestr(info,replacements.get(info.filename,src.read(info)))
        for name,data in (extra or {}).items(): dest.writestr(name,data)
    os.replace(x,p)


def vals(path: Path):
    with ZipFile(path) as z:
        result=[]
        for name in z.namelist():
            if name.startswith('word/') and name.endswith('.xml'):
                root=etree.fromstring(z.read(name))
                for el in root.iter():
                    if el.tag==W+'instrText': result.append((name,el.text))
                    if el.tag==W+'fldSimple':result.append((name,el.get(ATTR_INSTR)))
        return result


class FieldsRegression(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.src=self.root/'src.docx';self.out=self.root/'masked.docx';self.vault=self.root/'vault.json';self.restored=self.root/'restored.docx'

    def _mask(self,**kwargs):
        return mask_document(self.src,out=self.out,vault_path=self.vault,passphrase=P,**kwargs)

    def test_capture_and_scrub_hidden_code(self):
        mkfile(self.src)
        data=capture_docx_fields(self.src)
        self.assertEqual(len(data['parts']['word/document.xml']),1)
        scrub_docx_fields(self.src,self.out,data)
        self.assertNotIn('secret-stage19@example.invalid',str(vals(self.out)))
        self.assertEqual(len(vals(self.out)),1)

    def test_exact_recovery(self):
        mkfile(self.src)
        data=capture_docx_fields(self.src)
        scrub_docx_fields(self.src,self.out,data)
        restore_docx_fields(self.out,self.restored,data)
        self.assertEqual(vals(self.src),vals(self.restored))

    def test_encrypted_round_trip(self):
        mkfile(self.src)
        report=self._mask()
        self.assertFalse(report.clean)
        self.assertTrue(json.loads(self.vault.read_text(encoding='utf8'))['encrypted'])
        self.assertNotIn('secret-stage19@example.invalid',self.out.read_bytes().decode('latin-1',errors='ignore'))
        unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertEqual(vals(self.src),vals(self.restored))
        self.assertEqual(Document(str(self.restored)).paragraphs[0].text,'Основной текст.')

    def test_multiple_codes(self):
        mkfile(self.src,codes=[' HYPERLINK "secret-one" ',' MERGEFIELD "secret-two" '])
        self._mask();unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertEqual(vals(self.src),vals(self.restored))

    def test_simple_field(self):
        mkfile(self.src,simple=True)
        self._mask();self.assertNotIn('secret-stage19.invalid/path',str(vals(self.out)))
        unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertEqual(vals(self.src),vals(self.restored))

    def test_header(self):
        mkfile(self.src,header=True)
        self._mask();unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertEqual(vals(self.src),vals(self.restored))

    def test_footer(self):
        mkfile(self.src,footer=True)
        self._mask();unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertEqual(vals(self.src),vals(self.restored))

    def test_empty_document_no_fields(self):
        Document().save(str(self.src))
        self.assertEqual(capture_docx_fields(self.src),{'schema':1,'parts':{}})
        self._mask();unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertTrue(self.restored.is_file())

    def test_no_change_source(self):
        mkfile(self.src)
        digest=hashlib.sha256(self.src.read_bytes()).hexdigest()
        self._mask()
        self.assertEqual(digest,hashlib.sha256(self.src.read_bytes()).hexdigest())

    def test_wrong_vault_rejected(self):
        mkfile(self.src)
        self._mask()
        others=self.root/'other.docx';mkfile(others)
        other_v=self.root/'other.vault.json';other_export=self.root/'other.masked.docx'
        mask_document(others,out=other_export,vault_path=other_v,passphrase=P)
        with self.assertRaises(ValueError):
            unmask_document(self.out,other_v,out=self.restored,passphrase=P,mode='sequential')
        self.assertFalse(self.restored.exists())

    def test_modified_placeholder_rejected(self):
        mkfile(self.src)
        self._mask()
        with ZipFile(self.out) as z:raw=z.read('word/document.xml')
        root=etree.fromstring(raw)
        for el in root.iter():
            if el.tag==W+'instrText':el.text=' MANGLED_INSTRUCTION ';break
        rewritezip(self.out,{'word/document.xml':etree.tostring(root,encoding='utf-8')})
        with self.assertRaises(ValueError):
            unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertFalse(self.restored.exists())

    def test_extra_instruction_rejected(self):
        mkfile(self.src)
        self._mask()
        with ZipFile(self.out) as z:root=etree.fromstring(z.read('word/document.xml'))
        par=etree.SubElement(root.find('.//' + W+'body'),W+'p')
        inst=etree.SubElement(etree.SubElement(par,W+'r'),W+'instrText');inst.text='malicious'
        rewritezip(self.out,{'word/document.xml':etree.tostring(root,encoding='utf-8')})
        with self.assertRaises(ValueError):unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')

    def test_unexpected_xml_part_rejected(self):
        mkfile(self.src)
        raw=f'<w:comments xmlns:w="{W_NS}"><w:comment><w:p><w:r><w:instrText>Secret</w:instrText></w:r></w:p></w:comment></w:comments>'.encode()
        rewritezip(self.src,{},extra={'word/unexpected19.xml':raw})
        with self.assertRaises(ValueError): self._mask()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.vault.exists())

    def test_unsupported_field_not_silently_accepted(self):
        mkfile(self.src)
        with ZipFile(self.src) as z:root=etree.fromstring(z.read('word/document.xml'))
        instr=next(el for el in root.iter() if el.tag==W+'instrText')
        etree.SubElement(instr,W+'t').text='Secret'
        rewritezip(self.src,{'word/document.xml':etree.tostring(root,encoding='utf-8')})
        with self.assertRaises(ValueError):self._mask()

    def test_corrupt_vault_snapshot_rejected(self):
        mkfile(self.src)
        data=capture_docx_fields(self.src)
        data['parts']['word/document.xml'][0]['text']='changed'
        with self.assertRaises(ValueError):scrub_docx_fields(self.src,self.out,data)

    def test_missing_part_on_restore(self):
        mkfile(self.src)
        data=capture_docx_fields(self.src)
        scrub_docx_fields(self.src,self.out,data)
        del data['parts']['word/document.xml']
        with self.assertRaises(ValueError):restore_docx_fields(self.out,self.restored,data)

    def test_preserve_formatting(self):
        mkfile(self.src,body='Полужирный заголовок',bold=True)
        self._mask();unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertEqual(Document(str(self.restored)).paragraphs[0].text,'Полужирный заголовок')
        self.assertTrue(Document(str(self.restored)).paragraphs[0].runs[0].bold)

    def test_pdf_docx_gate(self):
        mkfile(self.src)
        self.assertFalse(self._mask().clean)

    def test_document_roundtrip_visible_text(self):
        mkfile(self.src,body='ООО «Ромашка» обратилось с письмом.')
        self._mask();unmask_document(self.out,self.vault,out=self.restored,passphrase=P,mode='sequential')
        self.assertEqual(Document(str(self.restored)).paragraphs[0].text,'ООО «Ромашка» обратилось с письмом.')

if __name__=='__main__':unittest.main(verbosity=2)
