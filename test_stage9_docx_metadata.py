# -*- coding: utf-8 -*-
"""Local synthetic-only regression tests for Stage 9, no network or client files."""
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

from pii_shield.docx_metadata import remove_docx_properties
from pii_shield import mask_document, unmask_document
from pii_shield.documents import open_document
from pii_shield.security_audit import audit_file

PASSWORD = 'STAGE-9-SYNTHETIC-PASSWORD-NOT-A-SECRET'


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_docx(path: Path, with_hyperlink: bool = False,
              with_deleted: bool = False) -> None:
    d = Document()
    p = d.add_paragraph('Контакт: ')
    r = p.add_run('masked-test@example.invalid')
    r.bold = True
    t = d.add_table(rows=1, cols=2)
    t.cell(0, 0).text = 'Сотрудник'
    t.cell(0, 1).text = 'Иванов Иван Иванович'
    d.core_properties.author = 'test-author@example.invalid'
    d.core_properties.last_modified_by = 'test-editor@example.invalid'
    d.core_properties.title = 'Секрет: Synthetic test'
    if with_hyperlink:
        rid = p.part.relate_to('mailto:still-hidden@example.invalid',
                              RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
        h = OxmlElement('w:hyperlink'); h.set(qn('r:id'), rid)
        rr = OxmlElement('w:r'); tt = OxmlElement('w:t'); tt.text = 'Внешняя ссылка'
        rr.append(tt); h.append(rr); p._p.append(h)
    if with_deleted:
        deleted = OxmlElement('w:del'); deleted.set(qn('w:id'), '1')
        rr = OxmlElement('w:r'); tt = OxmlElement('w:delText')
        tt.text = 'deleted-only@example.invalid'; rr.append(tt)
        deleted.append(rr); p._p.append(deleted)
    d.save(path)


class Stage9DocxMetadata(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='stage9_synthetic_')
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.source = self.root / 'source.docx'
        make_docx(self.source)

    def _masked(self, source=None):
        source = source or self.source
        return mask_document(source, out=self.root / 'masked.docx',
                             vault_path=self.root / 'vault.json', passphrase=PASSWORD)

    def test_01_docprops_entire_directory_removed(self):
        result = self._masked()
        with ZipFile(result.masked_path) as z:
            self.assertFalse([n for n in z.namelist() if n.lower().startswith('docprops/')])

    def test_02_author_and_editor_not_in_archive(self):
        result = self._masked()
        with ZipFile(result.masked_path) as z:
            raw = b'\n'.join(z.read(n) for n in z.namelist() if n.endswith(('.xml', '.rels')))
        self.assertNotIn(b'test-author@example.invalid', raw)
        self.assertNotIn(b'test-editor@example.invalid', raw)

    def test_03_original_is_not_modified(self):
        before = sha(self.source)
        self._masked()
        self.assertEqual(sha(self.source), before)
        self.assertEqual(Document(self.source).core_properties.author, 'test-author@example.invalid')

    def test_04_result_reopens_as_docx(self):
        result = self._masked()
        d = Document(result.masked_path)
        self.assertEqual(len(d.tables), 1)
        self.assertEqual(len(d.tables[0].rows), 1)

    def test_05_existing_paragraph_bold_is_preserved(self):
        result = self._masked()
        r = Document(result.masked_path).paragraphs[0].runs
        self.assertTrue(any(x.bold for x in r))
        self.assertIn('#EMAIL_', ''.join(x.text for x in r))

    def test_06_sequential_roundtrip_of_text_units(self):
        result = self._masked()
        restored, unknown = unmask_document(result.masked_path, result.vault_path,
                                           out=self.root / 'restored.docx',
                                           passphrase=PASSWORD)
        self.assertEqual(unknown, [])
        self.assertEqual(open_document(self.source).read_units(), open_document(restored).read_units())

    def test_07_sequential_restore_returns_original_properties(self):
        result = self._masked()
        restored, _ = unmask_document(result.masked_path, result.vault_path,
                                     out=self.root / 'restored.docx', passphrase=PASSWORD)
        original, recovered = Document(self.source), Document(restored)
        self.assertEqual(recovered.core_properties.author, original.core_properties.author)
        self.assertEqual(recovered.core_properties.last_modified_by,
                         original.core_properties.last_modified_by)
        self.assertEqual(recovered.core_properties.title, original.core_properties.title)
        with ZipFile(restored) as z:
            self.assertIn('docProps/core.xml', z.namelist())

    def test_08_always_blocks_external_release(self):
        result = self._masked()
        self.assertFalse(result.clean)
        self.assertTrue(any('audit:' in f.kind for f in result.residual))

    def test_09_hyperlink_is_scrubbed_and_still_blocked(self):
        make_docx(self.source, with_hyperlink=True)
        result = self._masked()
        with ZipFile(result.masked_path) as z:
            reltext = b'\n'.join(z.read(n) for n in z.namelist() if n.endswith('.rels'))
        self.assertNotIn(b'still-hidden@example.invalid', reltext)
        self.assertIn(b'pii-redacted.invalid', reltext)
        self.assertFalse(result.clean)

    def test_10_deleted_text_scrubbed_and_reversible_and_still_blocked(self):
        make_docx(self.source, with_deleted=True)
        result = self._masked()
        with ZipFile(result.masked_path) as z:
            data = z.read('word/document.xml')
        self.assertNotIn(b'deleted-only@example.invalid', data)
        restored, unknown = unmask_document(result.masked_path, result.vault_path,
                                           out=self.root / 'restored.docx',
                                           passphrase=PASSWORD)
        with ZipFile(restored) as z:
            original_deleted = z.read('word/document.xml')
        self.assertFalse(unknown)
        self.assertIn(b'deleted-only@example.invalid', original_deleted)
        self.assertFalse(result.clean)

    def test_11_same_path_is_rejected_without_damage(self):
        before = sha(self.source)
        with self.assertRaises(ValueError):
            remove_docx_properties(self.source, self.source)
        self.assertEqual(sha(self.source), before)

    def test_12_bad_zip_preserves_existing_destination(self):
        bad = self.root / 'bad.docx'; bad.write_bytes(b'not a ZIP')
        target = self.root / 'existing.docx'; target.write_bytes(b'existing file')
        with self.assertRaises(Exception):
            remove_docx_properties(bad, target)
        self.assertEqual(target.read_bytes(), b'existing file')

    def test_13_duplicate_zip_components_are_rejected(self):
        from zipfile import ZipFile, ZIP_DEFLATED
        duplicate = self.root / 'duplicate.docx'
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with ZipFile(self.source) as src, ZipFile(duplicate, 'w', ZIP_DEFLATED) as dst:
                for info in src.infolist():
                    dst.writestr(info, src.read(info))
                dst.writestr('docProps/core.xml', b'evil')
        with self.assertRaisesRegex(ValueError, 'повторяющиеся'):
            remove_docx_properties(duplicate, self.root / 'out.docx')

    def test_14_invalid_part_names_are_rejected(self):
        from zipfile import ZipFile, ZIP_DEFLATED
        improper = self.root / 'improper.docx'
        with ZipFile(self.source) as src, ZipFile(improper, 'w', ZIP_DEFLATED) as dst:
            for info in src.infolist():
                dst.writestr(info, src.read(info))
            dst.writestr('../docProps/private.xml', b'test')
        with self.assertRaisesRegex(ValueError, 'неоднозначные'):
            remove_docx_properties(improper, self.root / 'out.docx')

    def test_15_without_docprops_is_idempotent(self):
        first = self.root / 'first.docx'; second = self.root / 'second.docx'
        remove_docx_properties(self.source, first)
        remove_docx_properties(first, second)
        self.assertEqual(Document(first).paragraphs[0].text,
                         Document(second).paragraphs[0].text)
        with ZipFile(second) as z:
            self.assertFalse([n for n in z.namelist() if n.lower().startswith('docprops/')])

    def test_16_audit_still_has_deep_audit_required(self):
        result = self._masked()
        findings = audit_file(result.masked_path)
        self.assertTrue(any('deep-audit-required' in f.kind for f in findings))

    def test_17_metadata_is_encrypted_in_vault(self):
        result = self._masked()
        data = result.vault_path.read_text(encoding='utf-8')
        self.assertNotIn('test-author@example.invalid', data)
        self.assertNotIn('test-editor@example.invalid', data)
        self.assertTrue(result.vault_path.is_file())

    def test_18_unknown_tags_still_block_restore(self):
        result = self._masked()
        dest=self.root / 'restored.docx'
        # Edit the masked DOCX text while keeping its DOCX structure.
        incoming=Document(result.masked_path)
        incoming.paragraphs[0].add_run(' #PERSON_999999#')
        incoming.save(self.root / 'edited.docx')
        with self.assertRaisesRegex(ValueError, 'неизвестных тегов'):
            unmask_document(self.root / 'edited.docx', result.vault_path,
                            out=dest, passphrase=PASSWORD)
        self.assertFalse(dest.exists())

    def test_19_restored_docx_preserves_original_metadata_bytes(self):
        result = self._masked()
        restored, _ = unmask_document(result.masked_path, result.vault_path,
                                     out=self.root / 'restored.docx', passphrase=PASSWORD)
        with ZipFile(self.source) as original, ZipFile(restored) as back:
            source_props={n:original.read(n) for n in original.namelist()
                          if n.lower().startswith('docprops/')}
            restored_props={n:back.read(n) for n in back.namelist()
                            if n.lower().startswith('docprops/')}
        self.assertEqual(source_props, restored_props)



if __name__ == '__main__':
    unittest.main(verbosity=2)
