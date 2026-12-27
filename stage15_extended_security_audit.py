# -*- coding: utf-8 -*-
"""Stage 15, read-only extended synthetic security audit of docs-masked.

Run in a separate test directory using an installed virtual environment.
Creates synthetic documents and encrypted Vaults ONLY in an auto-deleting
TemporaryDirectory. Never reads client documents, never calls network/LLMs,
never patches source. Persistent output: numeric/category-only JSON and TXT.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from zipfile import ZIP_DEFLATED, ZipFile
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from pii_shield.pipeline import mask_document, unmask_document
from pii_shield.vault import Vault

W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
R = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
PKG = 'http://schemas.openxmlformats.org/package/2006/relationships'
CT = 'http://schemas.openxmlformats.org/package/2006/content-types'
EXAMPLE_PASSWORD = 'stage15-only-synthetic-data-passphrase-not-a-user-secret'
REPORT_JSON = ROOT / 'stage15_extended_security_report.json'
REPORT_TXT = ROOT / 'stage15_extended_security_report.txt'

# A synthetic marker that cannot be mistaken for a real client identifier.
CANARY_BASE = 'STAGE15_SYNTHETIC_PRIVATE_MARKER_'


def _write_json_atomic(path: Path, data: dict):
    temporary = path.with_name(path.name + '.tmp')
    try:
        temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _patch_zip(path: Path, *, updates: dict[str, bytes], extra: dict[str, bytes] | None = None):
    temp = path.with_name('tmp_' + path.name)
    with ZipFile(path, 'r') as src, ZipFile(temp, 'w') as out:
        for part in src.infolist():
            if part.filename not in (extra or {}):
                out.writestr(part, updates.get(part.filename, src.read(part.filename)))
        for name, content in (extra or {}).items():
            out.writestr(name, content, compress_type=ZIP_DEFLATED)
    os.replace(temp, path)


def _make_docx(path: Path, visible_email=False):
    from docx import Document
    doc = Document()
    doc.add_heading('Синтетический документ', 1)
    doc.add_paragraph('Проверка локального движка без персональных данных клиентов.')
    if visible_email:
        doc.add_paragraph('Email: stage15.synthetic@example.invalid')
    doc.save(path)


def _append_xml_to_docx(path: Path, xml_parent: str, xml_fragment: bytes):
    with ZipFile(path) as z:
        root = ET.fromstring(z.read('word/document.xml'))
    frag = ET.fromstring(xml_fragment)
    target = root.find('.//' + '{' + W + '}' + xml_parent)
    if target is None:
        raise RuntimeError('Не найден XML-контейнер ' + xml_parent)
    target.append(frag)
    _patch_zip(path, updates={'word/document.xml': ET.tostring(root, encoding='utf-8', xml_declaration=True)})


def _add_docx_part(path: Path, part: str, data: bytes, rel_type: str, content_type: str):
    with ZipFile(path) as z:
        ct = ET.fromstring(z.read('[Content_Types].xml'))
        rel = ET.fromstring(z.read('word/_rels/document.xml.rels'))
    ET.SubElement(ct, '{' + CT + '}Override', PartName='/' + part, ContentType=content_type)
    rid = 'rIdS15Synthetic'
    ET.SubElement(rel, '{' + PKG + '}Relationship', Id=rid, Type=rel_type,
                  Target=part.removeprefix('word/'))
    _patch_zip(path, updates={
        '[Content_Types].xml': ET.tostring(ct, encoding='utf-8', xml_declaration=True),
        'word/_rels/document.xml.rels': ET.tostring(rel, encoding='utf-8', xml_declaration=True),
    }, extra={part: data})


def _add_docx_custom_part(path: Path, marker: str):
    payload = ('<?xml version="1.0"?><item xmlns="urn:stage15:synthetic"><value>' +
               marker + '</value></item>').encode('utf-8')
    _add_docx_part(path, 'customXml/item1.xml', payload,
                   'http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXml',
                   'application/xml')


def _add_docx_comments(path: Path, marker: str):
    part = (f'<w:comments xmlns:w="{W}"><w:comment w:id="0" w:author="Synthetic" '
            f'w:initials="S"><w:p><w:r><w:t>{marker}</w:t></w:r></w:p>'
            f'</w:comment></w:comments>').encode('utf-8')
    _add_docx_part(path, 'word/comments.xml', part,
                   R + '/comments', 'application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml')


def _add_docx_footnotes(path: Path, marker: str, name='footnotes'):
    singular = 'footnote' if name == 'footnotes' else 'endnote'
    part = (f'<w:{name} xmlns:w="{W}"><w:{singular} w:id="2">'
            f'<w:p><w:r><w:t>{marker}</w:t></w:r></w:p></w:{singular}>'
            f'</w:{name}>').encode('utf-8')
    _add_docx_part(path, f'word/{name}.xml', part, R + '/' + name,
                   f'application/vnd.openxmlformats-officedocument.wordprocessingml.{name}+xml')


def _make_docx_instrtext(path: Path, marker: str):
    fragment = f'<w:p xmlns:w="{W}"><w:r><w:instrText xml:space="preserve">HYPERLINK {marker}</w:instrText></w:r></w:p>'.encode('utf-8')
    _append_xml_to_docx(path, 'body', fragment)


def _make_docx_content_control(path: Path, marker: str):
    # Same real-looking synthetic email as normal text, intentionally inside w:sdt.
    fragment = (f'<w:sdt xmlns:w="{W}"><w:sdtContent><w:p><w:r><w:t>{marker}'
                f'</w:t></w:r></w:p></w:sdtContent></w:sdt>').encode('utf-8')
    _append_xml_to_docx(path, 'body', fragment)


def _make_docx_textbox(path: Path, marker: str):
    fragment = (f'<w:p xmlns:w="{W}"><w:r><w:drawing><w:txbxContent><w:p>'
                f'<w:r><w:t>{marker}</w:t></w:r></w:p></w:txbxContent>'
                f'</w:drawing></w:r></w:p>').encode('utf-8')
    _append_xml_to_docx(path, 'body', fragment)


def _make_docx_insert_revision(path: Path, marker: str):
    frag = (f'<w:p xmlns:w="{W}"><w:ins w:id="9" w:author="Synthetic"><w:r>'
            f'<w:t>{marker}</w:t></w:r></w:ins></w:p>').encode('utf-8')
    _append_xml_to_docx(path, 'body', frag)


def _docx_contains_token(path: Path, token: str) -> bool:
    with ZipFile(path) as z:
        return any(token.encode('utf-8') in z.read(name) for name in z.namelist())


def _make_pdf(path: Path, modify=None):
    import fitz
    with fitz.open() as pdf:
        page = pdf.new_page(width=595, height=842)
        page.insert_text((50, 50), 'Synthetic PDF baseline, no real identifiers.')
        if modify is not None:
            modify(pdf, page)
        pdf.save(str(path), garbage=4, deflate=True)


def _pdf_annots(pdf, token):
    for page in pdf:
        for annot in page.annots() or []:
            if token in str(annot.info):
                return True
    return False


def _pdf_toc(pdf, token):
    return any(token in str(row) for row in pdf.get_toc())


def _pdf_widget(pdf, token):
    for page in pdf:
        for widget in page.widgets() or []:
            if token in str(widget.field_value):
                return True
    return False


def _pdf_action(pdf, token):
    for xref in range(1, pdf.xref_length()):
        for key in ('OpenAction', 'AA', 'JS'):
            if token in str(pdf.xref_get_key(xref, key)):
                return True
    return False


def _pdf_hidden_text(pdf, token):
    return any(token in page.get_text('text') for page in pdf)


def _do_mask(src: Path, out: Path, vault: Path, *, pdf=False):
    return mask_document(src, out=out, vault_path=vault,
                         passphrase=EXAMPLE_PASSWORD, pdf_redact=pdf)


def _classify_export(src: Path, out: Path, vault: Path, detect, *, pdf=False):
    """PASS if physically removed; BLOCKED if still present but gate rejects;
    CRITICAL if original survives and report.clean mistakenly approves export.
    """
    try:
        report = _do_mask(src, out, vault, pdf=pdf)
    except Exception:
        if out.exists():
            return ('ERROR', 'Обработка завершилась ошибкой, но файл экспорта создан')
        return ('BLOCKED', 'Операция отклонена до создания экспортного файла')
    if not report.masked_path or not report.masked_path.exists():
        return ('ERROR', 'Обработка не создала ожидаемый экспортный файл')
    retained = detect(report.masked_path)
    if retained and report.clean:
        return ('CRITICAL', 'Экспорт сохранил скрытый маркер при статусе clean=True')
    if retained:
        return ('BLOCKED', 'Скрытые данные остались в экспорте; статус clean=False')
    if report.clean:
        # A surprise 'clean' is itself a change in the current fail-closed policy.
        return ('CRITICAL', 'Структурированный документ преждевременно получил clean=True')
    return ('PASS', 'Скрытый маркер отсутствует в экспорте; clean=False')


def _pdf_export_has(path: Path, token: str, fn):
    import fitz
    with fitz.open(str(path)) as pdf:
        return fn(pdf, token)


def _probe_docx(tmp: Path, key: str, modify, visible_email=False):
    marker = CANARY_BASE + key
    src, out, vault = tmp / (key + '.docx'), tmp / (key + '.masked.docx'), tmp / (key + '.vault.json')
    _make_docx(src, visible_email)
    modify(src, marker)
    return _classify_export(src, out, vault,
                            lambda exported: _docx_contains_token(exported, marker))


def _probe_docx_detected(tmp: Path, key: str, modify):
    # For run-level structures, the exact synthetic email should be masked.
    email = 'stage15.synthetic@example.invalid'
    src, out, vault = tmp / (key + '.docx'), tmp / (key + '.masked.docx'), tmp / (key + '.vault.json')
    _make_docx(src)
    modify(src, email)
    result = _classify_export(src, out, vault, lambda exported: _docx_contains_token(exported, email))
    return result


def _probe_pdf(tmp: Path, key: str, modify, check):
    marker = CANARY_BASE + key
    src, out, vault = tmp / (key + '.pdf'), tmp / (key + '.masked.pdf'), tmp / (key + '.vault.json')
    _make_pdf(src, lambda doc, page: modify(doc, page, marker))
    return _classify_export(src, out, vault,
                            lambda exported: _pdf_export_has(exported, marker, check), pdf=True)


def _pdf_add_annotation(pdf, page, marker):
    page.add_text_annot((80, 110), marker)


def _pdf_add_toc(pdf, page, marker):
    pdf.set_toc([[1, marker, 1]])


def _pdf_add_action(pdf, page, marker):
    cat = pdf.pdf_catalog()
    pdf.xref_set_key(cat, 'OpenAction', f'<</S/JavaScript/JS({marker})>>')


def _pdf_add_page_action(pdf, page, marker):
    pdf.xref_set_key(page.xref, 'AA', f'<</O<</S/JavaScript/JS({marker})>>>>')


def _pdf_add_widget(pdf, page, marker):
    import fitz
    field = fitz.Widget()
    field.field_name = 'SyntheticField'
    field.field_type = fitz.PDF_WIDGET_TYPE_TEXT
    field.rect = fitz.Rect(80, 100, 300, 125)
    field.field_value = marker
    page.add_widget(field)


def _pdf_add_hidden_text(pdf, page, marker):
    # The result should usually be blocked but the raw text may survive if
    # detector does not treat it as PII. Tests a non-visible text channel.
    page.insert_text((80, 150), marker, render_mode=3)


def _local_state_integrity():
    state_file = ROOT / 'stage14_pdf_embedded_state.json'
    if not state_file.is_file():
        return ('SKIP', 'Нет локального файла состояния этапа 14')
    data = json.loads(state_file.read_text(encoding='utf-8'))
    mismatched = []
    files = data.get('files') or {}
    # Stage 16 intentionally changes pipeline.py and tags.py. Stage 14's
    # historical manifest stays immutable; check the new known post-state for
    # updated modules and Stage 14 hashes for all unmodified modules.
    newer = {
        'pii_shield/pipeline.py': '8558fb8a30c8634df3079943af073a49d3320f460aeedb65ddb8e76e03540e30',
        'pii_shield/documents.py': 'e44fc80f35b985594600213ff3a00881a65d62d5f56916c2c090a67cc7919ef7',
        'pii_shield/pdf_embedded.py': 'a81109b3cfb0d2f1031cad8f731319f988110576451ea0e6b864b03602b3a464',
        'pii_shield/pdf_bookmarks.py': '6460c05e2f677e454c0e0f7e5270d67a5e7022ed4f0a973d486f73651ae0607e',
        'pii_shield/tags.py': 'e74da1b30bb4664aa57609936e5e5babccd56b4d7fa038d0b33e0e4d80fdb7de',
    }
    for label, info in files.items():
        if not label.startswith('pii_shield/'):
            continue
        if not isinstance(info, dict) or not info.get('patched_sha256'):
            continue
        path = ROOT / label
        wanted = newer.get(label, info['patched_sha256'])
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != wanted:
            mismatched.append(label)
    # tags.py is not listed in Stage 14 manifest; verify it explicitly.
    tags_path = ROOT / 'pii_shield/tags.py'
    if not tags_path.is_file() or hashlib.sha256(tags_path.read_bytes()).hexdigest() != newer['pii_shield/tags.py']:
        mismatched.append('pii_shield/tags.py')
    if mismatched:
        return ('ERROR', f'Контрольные суммы исходников не совпадают: {len(mismatched)}')
    return ('PASS', f'Контрольные суммы исходников проверены: {sum(x.startswith("pii_shield/") for x in files) + 1}')


def _nonexistent_passphrase_is_blocked(tmp: Path):
    p = tmp / 'no-pass.txt'
    p.write_text('Нейтральный синтетический текст', encoding='utf-8')
    out, vault = tmp / 'no-pass.masked.txt', tmp / 'no-pass.vault.json'
    try:
        mask_document(p, out=out, vault_path=vault, passphrase=None)
    except (ValueError, TypeError):
        if out.exists() or vault.exists():
            return ('ERROR', 'При отсутствии пароля создан файл')
        return ('PASS', 'Без пароля отказ до записи файлов')
    return ('CRITICAL', 'Обработка без пароля неожиданно разрешена')


def _unknown_tag_is_blocked(tmp: Path, digits=6):
    p = tmp / f'unknown_{digits}.txt'
    p.write_text('Документ с тегом #PERSON_' + ('9' * digits) + '#.', encoding='utf-8')
    vault = tmp / 'known.vault.json'
    Vault().save(vault, EXAMPLE_PASSWORD)
    target = tmp / f'unexpected_restored_{digits}.txt'
    try:
        unmask_document(p, vault, out=target, passphrase=EXAMPLE_PASSWORD)
    except ValueError:
        return ('PASS', 'Неизвестный тег блокирует создание результата') if not target.exists() else ('CRITICAL', 'Создан частично восстановленный файл')
    return ('CRITICAL', 'Неизвестный тег не заблокировал восстановление')


def _failed_vault_write_is_atomic(tmp: Path):
    src = tmp / 'vault_fail_source.txt'
    src.write_text('Email: stage15.synthetic@example.invalid', encoding='utf-8')
    output = tmp / 'vault_fail_export.txt'
    vault_dir_instead_of_file = tmp / 'existing_dir_cannot_be_vault'
    vault_dir_instead_of_file.mkdir()
    try:
        mask_document(src, out=output, vault_path=vault_dir_instead_of_file,
                      passphrase=EXAMPLE_PASSWORD)
    except (ValueError, OSError):
        if output.exists():
            return ('CRITICAL', 'Vault не сохранился, но экспортный файл остался на диске')
        return ('PASS', 'Ошибка Vault не оставила незавершённый экспорт')
    return ('ERROR', 'Тест не вызвал ожидаемую ошибку записи Vault')


def _wrong_password_is_blocked(tmp: Path):
    path = tmp / 'wrong_password.vault.json'
    Vault().save(path, EXAMPLE_PASSWORD)
    try:
        Vault.load(path, EXAMPLE_PASSWORD + 'wrong')
    except Exception:
        return ('PASS', 'Неверный пароль отклонён')
    return ('CRITICAL', 'Vault открылся с неверным паролем')


def _structured_gate(tmp: Path, typ: str):
    src = tmp / ('gate.' + typ)
    if typ == 'pdf':
        _make_pdf(src)
    else:
        _make_docx(src)
    try:
        report = _do_mask(src, tmp / ('gate.masked.' + typ), tmp / ('gate.vault.json'), pdf=(typ == 'pdf'))
        if not report.clean:
            return ('PASS', 'Документ требует дополнительной проверки')
        return ('CRITICAL', 'Структурированный документ неожиданно clean=True')
    except Exception:
        return ('BLOCKED', 'Документ отклонён до разрешения экспорта')


def main():
    cases: list[dict[str, str]] = []
    def run(id, category, title, fn):
        try:
            outcome, note = fn()
            if outcome not in {'PASS', 'BLOCKED', 'CRITICAL', 'ERROR', 'SKIP'}:
                raise RuntimeError('Unknown category')
        except Exception as exc:
            # No original document contents or stack trace should enter report.
            outcome, note = 'ERROR', type(exc).__name__
        cases.append({'id': id, 'category': category, 'title': title,
                      'result': outcome, 'details': note})
        print(f'{outcome:8s} {id}: {title}', flush=True)

    run('ENV_01', 'integrity', 'Контрольные суммы установленных модулей', _local_state_integrity)
    with tempfile.TemporaryDirectory(prefix='docs_masked_stage15_synthetic_') as dirname:
        tmp = Path(dirname)
        run('DOCX_08', 'docx', 'Дополнительный customXml',
            lambda: _probe_docx(tmp, 'DOCX_08', _add_docx_custom_part))
        run('DOCX_09', 'docx', 'Скрытые комментарии Word',
            lambda: _probe_docx(tmp, 'DOCX_09', _add_docx_comments))
        run('DOCX_10', 'docx', 'Скрытые сноски Word',
            lambda: _probe_docx(tmp, 'DOCX_10', lambda f, t: _add_docx_footnotes(f, t, 'footnotes')))
        run('DOCX_11', 'docx', 'Скрытые концевые сноски Word',
            lambda: _probe_docx(tmp, 'DOCX_11', lambda f, t: _add_docx_footnotes(f, t, 'endnotes')))
        run('DOCX_12', 'docx', 'Поле instrText в теле Word',
            lambda: _probe_docx(tmp, 'DOCX_12', _make_docx_instrtext))
        run('DOCX_13', 'docx', 'Содержимое w:sdt с синтетическим email',
            lambda: _probe_docx_detected(tmp, 'DOCX_13', _make_docx_content_control))
        run('DOCX_14', 'docx', 'Текст в w:txbxContent с синтетическим email',
            lambda: _probe_docx_detected(tmp, 'DOCX_14', _make_docx_textbox))
        run('DOCX_15', 'docx', 'Отказ при непроверенных вставках tracked changes',
            lambda: _probe_docx(tmp, 'DOCX_15', _make_docx_insert_revision))
        run('PDF_07', 'pdf', 'Текст в аннотации PDF',
            lambda: _probe_pdf(tmp, 'PDF_07', _pdf_add_annotation, _pdf_annots))
        run('PDF_08', 'pdf', 'Заголовок закладки PDF',
            lambda: _probe_pdf(tmp, 'PDF_08', _pdf_add_toc, _pdf_toc))
        run('PDF_09', 'pdf', 'JavaScript в OpenAction PDF',
            lambda: _probe_pdf(tmp, 'PDF_09', _pdf_add_action, _pdf_action))
        run('PDF_10', 'pdf', 'JavaScript в действии страницы',
            lambda: _probe_pdf(tmp, 'PDF_10', _pdf_add_page_action, _pdf_action))
        run('PDF_11', 'pdf', 'Значение интерактивной формы PDF',
            lambda: _probe_pdf(tmp, 'PDF_11', _pdf_add_widget, _pdf_widget))
        run('PDF_12', 'pdf', 'Скрытый текстовый слой PDF',
            lambda: _probe_pdf(tmp, 'PDF_12', _pdf_add_hidden_text, _pdf_hidden_text))
        run('POLICY_08', 'safety', 'Отсутствующий пароль блокирует экспорт',
            lambda: _nonexistent_passphrase_is_blocked(tmp))
        run('RESTORE_02', 'restoration', 'Неизвестный тег из 6 цифр блокирует запись',
            lambda: _unknown_tag_is_blocked(tmp, 6))
        run('RESTORE_03', 'restoration', 'Изменённый тег из 7 цифр не принимается молча',
            lambda: _unknown_tag_is_blocked(tmp, 7))
        run('POLICY_09', 'safety', 'Сбой записи Vault не оставляет экспорт без Vault',
            lambda: _failed_vault_write_is_atomic(tmp))
        run('POLICY_10', 'safety', 'Неверный пароль не открывает Vault',
            lambda: _wrong_password_is_blocked(tmp))
        run('GATE_01', 'safety', 'DOCX не разрешён без глубокого аудита',
            lambda: _structured_gate(tmp, 'docx'))
        run('GATE_02', 'safety', 'PDF не разрешён без глубокого аудита',
            lambda: _structured_gate(tmp, 'pdf'))
    counts = dict(Counter(c['result'] for c in cases))
    report = {
        'tool': 'stage15_extended_security_audit',
        'timestamp_utc': datetime.now(timezone.utc).isoformat(),
        'uses_only_synthetic_data': True,
        'modifies_engine_code': False,
        'has_network_access': False,
        'python': sys.version.split()[0],
        'cases': cases,
        'summary': {name: counts.get(name, 0) for name in ('PASS', 'BLOCKED', 'CRITICAL', 'ERROR', 'SKIP')},
        'interpretation': {
            'PASS': 'Проверка защиты или физического удаления пройдена',
            'BLOCKED': 'Экспорт отказан либо сохранил маркер, но clean=False: не отправлять файл',
            'CRITICAL': 'Выявлен возможный пропуск барьера безопасности',
            'ERROR': 'Тест не завершён корректно, требуется диагностика',
            'SKIP': 'Условие теста отсутствует, проверка не выполнялась',
        },
        'notice': 'Это неполный набор синтетических проверок. PASS не означает безопасность документа.',
    }
    _write_json_atomic(REPORT_JSON, report)
    lines = [
        'Этап 15. Расширенный синтетический аудит docs-masked',
        'Никакие исходные документы, Vault и программные файлы не изменялись.',
        '',
    ]
    lines += [f"{c['result']:8s} {c['id']}: {c['title']}" for c in cases]
    lines += ['', 'Итог: ' + '  '.join(f'{k}={v}' for k, v in report['summary'].items()),
              'BLOCKED не является PASS: обнаружено неустранённое содержимое или отказ обработки.',
              'Автоматическая передача PDF/DOCX внешним сервисам по-прежнему запрещена.']
    REPORT_TXT.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('Отчёты:', REPORT_JSON.name, REPORT_TXT.name)
    print('Итог:', report['summary'])
    return 2 if counts.get('CRITICAL', 0) or counts.get('ERROR', 0) else 0


if __name__ == '__main__':
    sys.exit(main())
