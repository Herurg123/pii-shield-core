# -*- coding: utf-8 -*-
"""Проверка неизменности актуального снимка исходников и тестов."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "docs" / "audits" / "ci_source_hashes.json"

def main():
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    expected = data["source_modules"] + data["tests"] + data["entry_points"] + data["fixtures"] + data["release_contract_files"]
    if (len(data["source_modules"]) != 26 or len(data["tests"]) != 41
            or {item["path"] for item in data["tests"]} != (
                {p.name for p in ROOT.glob("test_stage*.py")} |
                {"tests/test_pii_shield.py", "stage15_extended_security_audit.py"})
            or len(list(ROOT.glob("test_stage*.py"))) != 39
            or len(data["fixtures"]) != 2
            or {item["path"] for item in data["release_contract_files"]} != {
                "pyproject.toml", "requirements/windows-cp312-x64.txt",
                "docs/sync01/WINDOWS_PROFILE.json", "scripts/check_repository.py",
                "scripts/run_regression.py", "scripts/verify_snapshot.py",
                "samples/make_samples.py", "MANIFEST.in"}
            or len(data["release_contract_files"]) != 8
            or [item["path"] for item in data["entry_points"]] != ["mcp_server.py"]
            or len({item["path"] for item in expected}) != len(expected)):
        raise SystemExit("FAIL: неправильное количество исходных файлов в эталоне")
    for item in expected:
        p = ROOT / item["path"]
        if not p.is_file():
            raise SystemExit(f"FAIL: отсутствует {item['path']}")
        raw = p.read_bytes()
        if len(raw) != item["bytes"] or hashlib.sha256(raw).hexdigest() != item["sha256"]:
            raise SystemExit(f"FAIL: изменён без перевыпуска эталона {item['path']}")
    print(f"PASS: SHA-256 и размеры подтверждены для {len(expected)} файлов.")
    print("ВНИМАНИЕ: целостность не равнозначна безопасности или успешным регрессиям.")

if __name__ == "__main__":
    main()
