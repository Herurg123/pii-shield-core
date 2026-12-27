# -*- coding: utf-8 -*-
"""Тесты pii_shield: детекция, склейка персон, круговорот по форматам, шлюз."""
from __future__ import annotations

import json
import os
import stat
import shutil
from unittest.mock import patch
from pathlib import Path

import pytest

from pii_shield import (
    LeakGuardError,
    MaskConfig,
    Vault,
    mask_document,
    mask_text,
    mask_units,
    unmask_document,
    unmask_text,
    verify,
)
from pii_shield.detectors import inn_ok, luhn_ok, ogrn_ok, snils_ok
from pii_shield.documents import open_document
from pii_shield.llm import send
from pii_shield.tags import STRICT_TAG_RE

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
# Только тестовая парольная фраза, не использовать для реальных проектов.
TEST_PASSWORD = "STAGE25-SYNTHETIC-ONLY"


# ------------------------------------------------------------------ валидаторы

def test_checksums():
    assert luhn_ok("4111111111111111")
    assert not luhn_ok("4111111111111112")
    assert snils_ok("000-000-001 01")
    assert not snils_ok("000-000-001 02")
    # Синтетический контрольный пример: вычисляем последнюю цифру отдельно.
    prefix = "990000000"
    digit = str(sum(int(d) * w for d, w in zip(prefix, (2, 4, 10, 3, 5, 9, 4, 6, 8))) % 11 % 10)
    assert inn_ok(prefix + digit)
    assert not inn_ok(prefix + str((int(digit) + 1) % 10))
    assert ogrn_ok("1000000000010")
    assert not ogrn_ok("1000000000011")


# ------------------------------------------------------------------- детекция

@pytest.mark.parametrize("text,label", [
    ("пишите на ivan@example.invalid", "EMAIL"),
    ("тел. +7 (000) 000-00-01", "PHONE"),
    ("СНИЛС 000-000-001 01", "SNILS"),
    ("ОГРН 1000000000010", "OGRN"),
    ("карта 4111 1111 1111 1111", "CARD"),
    ("паспорт 00 00 000001", "PASSPORT"),
    ("000000, г. Тестоград, ул. Примерная, д. 12, кв. 45", "ADDRESS"),
    ("ООО «Ромашка»", "ORG"),
    ("Иванов Иван Иванович", "PERSON"),
    ("Ivanov Ivan Ivanovich", "PERSON"),
    ("IBAN DE09000000000000000001", "IBAN"),
    ("госномер А000АА000", "PLATE"),
    ("12.03.1985 г.р.", "BIRTHDATE"),
])
def test_detects(text, label):
    labels = {s.label for s in mask_text(text).spans}
    assert label in labels, f"{label} не найден в {text!r}: {labels}"


def test_no_false_positives_on_plain_text():
    text = ("Настоящий Договор регулирует отношения Сторон. "
            "Общество вправе привлекать Исполнителя. Итого 100 рублей.")
    assert mask_text(text).text == text


def test_dates_off_by_default():
    r = mask_text("Договор от 01.02.2024 действует год.")
    assert "01.02.2024" in r.text
    cfg = MaskConfig().enable("DATE")
    assert "01.02.2024" not in mask_text("Договор от 01.02.2024", cfg=cfg).text


# ------------------------------------------------------------- склейка персон

def test_person_case_forms_share_tag():
    r = mask_text("Иванов Иван Иванович пришёл. Иванову выдан пропуск. Иванов И.И. подписал.")
    assert r.text.count("#PERSON_1#") == 3
    assert len([k for k in r.vault.entities if k.startswith("PERSON")]) == 1


def test_homonyms_do_not_merge():
    r = mask_text("Петров Алексей Иванович и Петрова Мария Сергеевна — разные люди.")
    persons = [k for k in r.vault.entities if k.startswith("PERSON")]
    assert len(persons) == 2


def test_person_index_across_units():
    units = ["Кузнецову выдан пропуск", "Сотрудник Кузнецов Иван Петрович"]
    masked, vault, _ = mask_units(units)
    assert masked[0].startswith("#PERSON_1#") and "#PERSON_1#" in masked[1]


def test_geo_not_person():
    r = mask_text("Совещание прошло в г. Москва и в г. Казань.")
    assert "PERSON" not in {s.label for s in r.spans}


# ------------------------------------------------------------------ круговорот

def test_roundtrip_text_is_exact():
    src = (SAMPLES / "zapiska.txt").read_text(encoding="utf-8")
    r = mask_text(src)
    back, unknown = unmask_text(r.text, r.vault, mode="sequential")
    assert back == src and not unknown


def test_model_answer_restores_canonical():
    r = mask_text("Исполнитель Иванов Иван Иванович, почта iv@example.invalid")
    answer = "Итог: #PERSON_1# отвечает за задачу, писать на #EMAIL_1#."
    restored, unknown = unmask_text(answer, r.vault, mode="canonical")
    assert "Иванов Иван Иванович" in restored and "iv@example.invalid" in restored and not unknown


def test_tolerates_mangled_tags_from_model():
    r = mask_text("Иванов Иван Иванович")
    for variant in ("**#PERSON_1#**", "[[PERSON_1]]", "PERSON_1", "# PERSON_1 #", "`#person_1#`"):
        restored, _ = unmask_text(variant, r.vault, mode="canonical")
        assert "Иванов Иван Иванович" in restored, variant


@pytest.mark.parametrize("name", ["zapiska.txt", "zapiska.md", "sotrudniki.csv",
                                  "zayavka.json", "sotrudniki.xlsx", "zapiska.docx",
                                  "pismo.html"])
def test_roundtrip_documents(tmp_path, name):
    src = tmp_path / name
    shutil.copy(SAMPLES / name, src)
    original = src.read_bytes()
    report = mask_document(src, passphrase=TEST_PASSWORD)
    kinds = {f.kind for f in report.residual}
    # Проверка обратимости не означает разрешения на внешнюю отправку.
    if src.suffix == ".txt":
        assert report.clean and not kinds
    else:
        assert not report.clean
        assert ("audit:deep-audit-required" if src.suffix == ".docx"
                else "audit:not-yet-audited") in kinds
        # Не скрывать дополнительные находки за структурным запретом.
        assert all(kind.startswith("audit:") for kind in kinds)
    assert report.spans and report.vault.entities
    assert json.loads(report.vault_path.read_text(encoding="utf-8"))["encrypted"] is True
    with pytest.raises(ValueError):
        Vault.load(report.vault_path)
    restored, unknown = unmask_document(report.masked_path, report.vault_path,
                                         passphrase=TEST_PASSWORD)
    assert open_document(src).read_units() == open_document(restored).read_units()
    assert src.read_bytes() == original
    assert not unknown


def test_docx_keeps_run_formatting(tmp_path):
    import docx
    src = tmp_path / "zapiska.docx"
    shutil.copy(SAMPLES / "zapiska.docx", src)
    report = mask_document(src, passphrase=TEST_PASSWORD)
    assert not report.clean
    runs = docx.Document(str(report.masked_path)).paragraphs[1].runs
    bold = [r for r in runs if r.bold]
    assert bold and STRICT_TAG_RE.fullmatch(bold[0].text)
    assert bold[0].text.startswith("#PERSON")
    assert bold[0].text.endswith("~p" + report.vault.meta["tag_scope_v1"])
    restored, unknown = unmask_document(report.masked_path, report.vault_path,
                                         passphrase=TEST_PASSWORD)
    old_runs = docx.Document(str(src)).paragraphs[1].runs
    new_runs = docx.Document(str(restored)).paragraphs[1].runs
    assert not unknown
    # Историческая регрессия проверяла выделение ФИО жирным.
    # Полное соответствие границ runs не доказано: см. ограничение Stage 25.
    assert "".join(r.text for r in new_runs) == "".join(r.text for r in old_runs)
    assert "".join(r.text for r in new_runs if r.bold) == "".join(r.text for r in old_runs if r.bold)


def test_table_column_header_gives_context(tmp_path):
    src = tmp_path / "sotrudniki.csv"
    shutil.copy(SAMPLES / "sotrudniki.csv", src)
    report = mask_document(src, passphrase=TEST_PASSWORD)
    assert "INN" in {s.label for s in report.spans}
    assert not report.clean
    assert "audit:not-yet-audited" in {f.kind for f in report.residual}


# ------------------------------------------------------------------ шлюз/сейф

def test_send_blocks_unmasked_text(tmp_path, monkeypatch):
    from pii_shield import llm
    monkeypatch.setattr(llm, "AUDIT_LOG", tmp_path / "egress.jsonl")
    with patch.object(llm, "_dispatch_provider") as provider:
        with pytest.raises(LeakGuardError):
            send("Иванов Иван Иванович, +7 000 000-00-01", "суммируй", provider="openai")
        provider.assert_not_called()


def test_verify_reports_residual():
    assert verify("Позвоните на +7 000 000-00-01")
    assert not verify("Позвоните на #PHONE_1#")


def test_vault_encryption_roundtrip(tmp_path):
    r = mask_text("Иванов Иван Иванович, iv@example.invalid")
    path = tmp_path / "v.json"
    r.vault.save(path, passphrase="секрет")
    assert "Иванов" not in path.read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        Vault.load(path, passphrase="не тот")
    loaded = Vault.load(path, passphrase="секрет")
    assert loaded.entities["PERSON_1"].canonical == "Иванов Иван Иванович"


def test_vault_file_permissions(tmp_path):
    r = mask_text("Иванов Иван Иванович")
    path = tmp_path / "v.json"
    with pytest.raises(ValueError):
        r.vault.save(path)
    assert not path.exists()
    with patch("pii_shield.vault.os.chmod", wraps=os.chmod) as chmod:
        r.vault.save(path, passphrase=TEST_PASSWORD)
        assert any(call.args[1] == 0o600 for call in chmod.call_args_list)
    assert json.loads(path.read_text(encoding="utf-8"))["encrypted"] is True
    assert Vault.load(path, TEST_PASSWORD).to_dict() == r.vault.to_dict()
    # POSIX mode bits do not describe Windows ACLs. Verify the mode only on POSIX.
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_custom_terms_and_allowlist():
    cfg = MaskConfig(custom_terms=["Проект Феникс"], allowlist=["ООО «Ромашка»"])
    r = mask_text("Проект Феникс ведёт ООО «Ромашка».", cfg=cfg)
    assert "#CUSTOM_1#" in r.text and "ООО «Ромашка»" in r.text


def test_full_ask_cycle_without_network(tmp_path, monkeypatch):
    """Полный круг с подставным провайдером: наружу уходит только маска."""
    from pii_shield import llm, pipeline

    sent: dict[str, str] = {}
    monkeypatch.setattr(llm, "AUDIT_LOG", tmp_path / "egress.jsonl")

    def fake(provider, system, user, model=None, max_tokens=16000, effort="high"):
        sent["payload"] = user
        tokens = [m.group(0) for m in STRICT_TAG_RE.finditer(user)]
        person = next(t for t in tokens if t.startswith("#PERSON_1#~p"))
        phone = next(t for t in tokens if t.startswith("#PHONE_1#~p"))
        return llm.LLMResponse(f"Ответственный — {person}, телефон {phone}.",
                               provider, model or "fake", {"input": 1, "output": 1})

    # Подменяем только транспорт; send и call_provider остаются настоящими.
    monkeypatch.setattr(llm, "_dispatch_provider", fake)
    src = tmp_path / "zapiska.txt"
    shutil.copy(SAMPLES / "zapiska.txt", src)
    res = pipeline.ask_document(src, "Кто ответственный?", provider="openai",
                                passphrase=TEST_PASSWORD)
    assert "Тестов" not in sent["payload"] and "000-00-01" not in sent["payload"]
    assert res.report.vault.rendered("PERSON_1") in sent["payload"]
    assert res.report.vault.rendered("PHONE_1") in sent["payload"]
    assert "Образцов Иван Петрович" in res.answer
    assert "+7 (000) 000-00-01" in res.answer
    assert not res.unknown_tags
    events = [json.loads(line) for line in llm.AUDIT_LOG.read_text(encoding="utf-8").splitlines()]
    assert [event["status"] for event in events] == ["pending", "ok"]
    assert json.loads(res.report.vault_path.read_text(encoding="utf-8"))["encrypted"] is True


def test_canonical_prefers_nominative():
    r = mask_text("Письмо Кузнецову Ивану Петровичу. Подписал Кузнецов Иван Петрович.")
    assert r.vault.canonical_of("PERSON", 1) == "Кузнецов Иван Петрович"


@pytest.mark.parametrize("oblique,nominative", [
    ("Кузнецову Ивану Петровичу", "Кузнецов Иван Петрович"),
    ("Петровой Марии Сергеевны", "Петрова Мария Сергеевна"),
    ("Примерского Фёдора Михайловича", "Примерский Фёдор Михайлович"),
    ("Примерской Софьи Васильевны", "Примерская Софья Васильевна"),
])
def test_nominative_reconstruction(oblique, nominative):
    """Даже если в документе только косвенный падеж, в ответ модели
    подставляется именительный."""
    r = mask_text(f"Направлено {oblique} по адресу.")
    assert r.vault.canonical_of("PERSON", 1) == nominative
    restored, _ = unmask_text("Ответственный — #PERSON_1#.", r.vault, mode="canonical")
    assert restored == f"Ответственный — {nominative}."


def test_sequential_restore_keeps_original_case_form():
    """А точное восстановление документа возвращает исходную словоформу."""
    src = "Направлено Кузнецову Ивану Петровичу."
    r = mask_text(src)
    assert unmask_text(r.text, r.vault, mode="sequential")[0] == src


# --------------------------------------- синтетические эквиваленты структурных случаев

@pytest.mark.parametrize("text", [
    "000000, г. Тестоград, ул. Примерная, д. 12, корп. 3, кв. 45",
    "г. Примерск, 000001, Тестовый проезд, д. 49, лит. А",
    "000002, г. Тестоград, ул. Макетная, д. 11, корп. 2, кв. 47",
    "г. Тест-на-Реке, ул. Примерная, д. 5, оф. 12",
    "000003, г. Примерск, ул. Большая Тестовая, д. 36, стр. 2, офис 415",
])
def test_address_is_captured_whole(text):
    """Адрес должен скрываться целиком: хвост «кв. 45» — тоже персональные данные."""
    assert mask_text(text).text == "#ADDRESS_1#"


def test_registry_codes_are_masked():
    r = mask_text("к/с 00000000000000000001, БИК 000000001, ОКТМО 00000001")
    assert "00000001" not in r.text and "DOCNUM" in {s.label for s in r.spans}


def test_ogrn_with_keyword_masked_even_if_checksum_fails():
    r = mask_text("ИНН/КПП: 7700000000 / 770000001, ОГРН 1234567890123")
    assert "1234567890123" not in r.text


def test_long_legal_form_org():
    text = ('федеральное государственное автономное образовательное учреждение '
            'высшего образования «Северный политехнический институт»')
    assert mask_text(text).text == "#ORG_1#"


def test_docx_traversal_reaches_structured_content(tmp_path):
    """Абзацы внутри w:sdt должны читаться наравне с обычными.

    Синтетическая структурная регрессия: конструкторы документов и
    поля контента Word заворачивают абзацы в структурные элементы, которых
    document.paragraphs не видит. Из-за этого читалась только одна колонка
    блока реквизитов, а вторая уходила бы в модель как есть.
    """
    import docx
    src = SAMPLES / "structured.docx"
    assert len(docx.Document(str(src)).paragraphs) < len(open_document(src).read_units()), (
        "фикстура должна содержать абзац, невидимый для document.paragraphs")

    dst = tmp_path / src.name
    shutil.copy(src, dst)
    report = mask_document(dst, passphrase=TEST_PASSWORD)
    values = {e.canonical for e in report.vault.entities.values()}
    assert any("Примерова" in v for v in values), "потерян абзац внутри w:sdt"
    assert not report.clean
    assert "audit:deep-audit-required" in {f.kind for f in report.residual}
    assert all(f.kind.startswith("audit:") for f in report.residual)

    restored, unknown = unmask_document(report.masked_path, report.vault_path,
                                         passphrase=TEST_PASSWORD)
    assert not unknown
    assert open_document(src).read_units() == open_document(restored).read_units()


def test_private_documents_excluded_from_ci():
    """В автоматическом прогоне реальные документы не открываются ни при каких условиях.

    Исторический тест локальных примеров сохранён в предыдущем Git-коммите.
    Проверка пользовательских документов должна выполняться отдельно от CI.
    """
    folder = Path(__file__).resolve().parent.parent / "examples"
    if os.environ.get("CI", "").lower() == "true":
        assert not (folder.exists() and any(p.is_file() for p in folder.rglob("*"))), (
            "Каталог локальных примеров не должен содержать файлы в CI")
    else:
        pytest.skip("Локальные реальные документы намеренно исключены из автоматического набора")


def test_passport_department_code_and_issue_date():
    """Код подразделения и дата выдачи — такая же часть паспортных данных."""
    text = ("паспорт 00 00 000001, выдан ОВД района 24.06.2013, "
            "код подразделения 000-001")
    r = mask_text(text)
    assert "000-001" not in r.text
    assert "24.06.2013" not in r.text
    assert "DOCDATE" in {s.label for s in r.spans}


def test_plain_dates_still_visible_by_default():
    assert "01.02.2024" in mask_text("Договор от 01.02.2024 действует год.").text


# ------------------------------------------------------------------ MCP-сервер

def _rpc(handle, method, params=None, rid=1):
    return handle({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})


def test_mcp_handshake_and_tool_list():
    import mcp_server
    init = _rpc(mcp_server.handle, "initialize", {"protocolVersion": "2025-06-18"})
    assert init["result"]["serverInfo"]["name"] == "pii-shield-core"
    assert "tools" in init["result"]["capabilities"]
    assert mcp_server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    names = [t["name"] for t in _rpc(mcp_server.handle, "tools/list")["result"]["tools"]]
    assert {"mask_text", "unmask_text", "verify_text", "scan_document"} <= set(names)


def test_mcp_roundtrip_through_tools(tmp_path, monkeypatch):
    import mcp_server
    monkeypatch.setattr(mcp_server, "VAULT_DIR", tmp_path / "vaults")
    monkeypatch.setenv("DOCS_MASKED_VAULT_PASSPHRASE", TEST_PASSWORD)

    def call(name, args):
        res = _rpc(mcp_server.handle, "tools/call", {"name": name, "arguments": args})["result"]
        assert not res["isError"], res["content"][0]["text"]
        return json.loads(res["content"][0]["text"])

    masked = call("mask_text", {"text": "Договор с Ивановым Иваном Ивановичем, тел. +7 000 000-00-01"})
    assert "Иванов" not in masked["masked_text"] and masked["safe_to_send"]
    saved = tmp_path / "vaults" / (masked["vault_id"] + ".json")
    assert json.loads(saved.read_text(encoding="utf-8"))["encrypted"] is True
    with pytest.raises(ValueError):
        Vault.load(saved)

    checked = call("verify_text", {"text": masked["masked_text"]})
    assert checked["safe_to_send"]

    back = call("unmask_text", {"text": "Ответственный — #PERSON_1#.",
                                "vault_id": masked["vault_id"]})
    assert back["text"] == "Ответственный — Иванов Иван Иванович."


def test_mcp_reports_tool_errors_without_breaking_protocol():
    import mcp_server
    res = _rpc(mcp_server.handle, "tools/call",
               {"name": "scan_document", "arguments": {"path": "/нет/такого/файла.docx"}})["result"]
    assert res["isError"] and "content" in res
    assert "error" not in _rpc(mcp_server.handle, "ping")
