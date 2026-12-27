# -*- coding: utf-8 -*-
"""Консервативная проверка отслеживаемых файлов перед CI.

Не является полным поиском PII, секретов или аудитом истории Git.
Выводит только путь, номер строки и категорию, не значения.
"""
import re
import subprocess
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
RULES = {
    "github-token": rb"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})",
    "openai-key": rb"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}",
    "anthropic-key": rb"sk-ant-[A-Za-z0-9_-]{32,}",
    "aws-key-id": rb"(?:AKIA|ASIA)[A-Z0-9]{16}",
    "google-api-key": rb"AIza[0-9A-Za-z_-]{35}",
    "slack-token": rb"xox[baprs]-[A-Za-z0-9-]{20,}",
    "private-key": rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
}
PRIVATE_DIRS = {".pii_shield", ".docs_masked", "pii-shield-data", "ci-results"}
PRIVATE_NAMES = {"state.pii", "egress.jsonl", ".env", "id_rsa", "id_ed25519"}
TEXT_SUFFIXES = {".py", ".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg"}
TEXT_NAMES = {"license", ".gitignore", ".gitattributes", "notice", "copying"}
# Разрешены только два закреплённых синтетических TSV; их байты проверяет verify_snapshot.
KZ_FIXTURES = {"docs/kz02a/cases.tsv", "docs/kz02a/holdout.tsv"}


def approved_text_path(name):
    path = PurePosixPath(name)
    return (path.suffix.lower() in TEXT_SUFFIXES or path.name.lower() in TEXT_NAMES
            or name in KZ_FIXTURES or name == "MANIFEST.in")

def forbidden_path(name):
    parts = PurePosixPath(name.lower()).parts
    leaf = parts[-1]
    return (any(p in PRIVATE_DIRS for p in parts)
            or leaf in PRIVATE_NAMES or leaf.startswith(".env.")
            or leaf.startswith((".pii-write-", ".pii-export-", ".pii-risk-"))
            or ".vault" in leaf or leaf.endswith((".pii", ".pem", ".key", ".p12", ".pfx",
                                                ".sqlite", ".sqlite3", ".db", ".log"))
            or any(p.endswith(("_backups", "_payload")) for p in parts)
            or re.search(r"(?:masked|restored)\.", leaf) is not None
            or re.search(r"^stage.*_(?:state|report)\.", leaf) is not None)

def findings(raw):
    for category, pattern in RULES.items():
        for match in re.finditer(pattern, raw):
            yield category, raw.count(b"\n", 0, match.start()) + 1

def self_test():
    assert forbidden_path("PII-Shield-Data/project/state.pii")
    assert forbidden_path("folder/.env.local")
    assert forbidden_path("sample.txt.vault.json")
    assert not forbidden_path("tests/test_pii_shield.py")
    assert all(approved_text_path(name) and not forbidden_path(name) for name in KZ_FIXTURES)
    assert not approved_text_path("docs/kz02a/unknown.tsv")
    assert not approved_text_path("samples/cases.tsv")
    assert approved_text_path("MANIFEST.in")
    assert not approved_text_path("other.in")
    fake = b"gh" + b"p_" + b"A" * 36
    assert list(findings(b"example\n" + fake)) == [("github-token", 2)]
    assert not list(findings(b"synthetic@example.invalid"))
    fake = b"-----BEGIN " + b"PRIVATE KEY-----"
    assert list(findings(fake)) == [("private-key", 1)]

def main():
    self_test()
    files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).split(b"\0")
    count = errors = 0
    for entry in files:
        if not entry:
            continue
        name = entry.decode("utf-8")
        path = ROOT / name
        count += 1
        if forbidden_path(name):
            print(f"FAIL: {name}: запрещённый путь")
            errors += 1
            continue
        if (path.is_symlink() or not path.is_file()
                or not approved_text_path(name)):
            print(f"FAIL: {name}: неизвестный тип файла; требуется проверка")
            errors += 1
            continue
        raw = path.read_bytes()
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            print(f"FAIL: {name}: не UTF-8; требуется проверка")
            errors += 1
            continue
        if b"\0" in raw:
            print(f"FAIL: {name}: двоичное содержимое")
            errors += 1
            continue
        for category, line in findings(raw):
            print(f"FAIL: {name}:{line}: {category}")
            errors += 1
    print(f"Проверено файлов: {count}; находок: {errors}.")
    return int(bool(errors))

if __name__ == "__main__":
    raise SystemExit(main())
