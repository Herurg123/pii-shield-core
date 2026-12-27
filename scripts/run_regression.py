# -*- coding: utf-8 -*-
"""Два обязательных набора: регрессии этапов и адаптированные upstream-тесты.

Исторические исходники B7 сохранены; Stage 25 согласует тесты с действующим
контрактом без ослабления защит. Аргумент legacy сохранён для совместимости.
"""
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ["zapiska.txt", "zapiska.md", "zapiska.docx", "sotrudniki.csv",
           "sotrudniki.xlsx", "zayavka.json", "pismo.html", "structured.docx"]


def require_pass(report: Path) -> None:
    """Новый JUnit обязателен: exit 0 pytest не означает отсутствие SKIP."""
    root = ET.parse(report).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    if not suites:
        raise ValueError("JUnit: отсутствуют наборы")
    total = 0
    for suite in suites:
        count = int(suite.attrib["tests"])
        if count <= 0 or any(int(suite.attrib[key]) != 0
                            for key in ("failures", "errors", "skipped")):
            raise ValueError("JUnit: пустой набор либо FAIL/ERROR/SKIP")
        if any(next(suite.iter(name), None) is not None
               for name in ("failure", "error", "skipped")):
            raise ValueError("JUnit: обнаружен FAIL/ERROR/SKIP в тесте")
        if not suite.findall("testcase"):
            raise ValueError("JUnit: отсутствуют результаты тестов")
        total += count
    print(f"PASS: JUnit, tests={total}, failures=0, errors=0, skipped=0", flush=True)


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("stage", "legacy"):
        raise SystemExit("Использование: python scripts/run_regression.py stage|legacy")
    missing = [name for name in SAMPLES if not (ROOT / "samples" / name).is_file()]
    if missing:
        raise SystemExit("FAIL: отсутствуют синтетические фикстуры: " + ", ".join(missing))
    stage_tests = [p.name for p in sorted(ROOT.glob("test_stage*.py"))]
    if len(stage_tests) != 39:
        raise SystemExit(f"FAIL: ожидалось 39 файлов stage, найдено {len(stage_tests)}")
    legacy = sys.argv[1] == "legacy"
    suite = ["tests/test_pii_shield.py"] if legacy else stage_tests
    (ROOT / "ci-results").mkdir(exist_ok=True)
    report = "ci-results/legacy-upstream.xml" if legacy else "ci-results/stage-regressions.xml"
    print("SUITE:", "ADAPTED UPSTREAM (strict regression gate)" if legacy
          else "STAGES 2-24 + 26-29H + 30A-C + 31A-B + 32 (strict security regression gate)", flush=True)
    report_path = ROOT / report
    report_path.unlink(missing_ok=True)
    code = subprocess.call([sys.executable, "-m", "pytest", "-q",
                            "--timeout=180", f"--junitxml={report}", *suite], cwd=ROOT)
    if code:
        return code
    try:
        require_pass(report_path)
    except (OSError, ET.ParseError, KeyError, ValueError) as exc:
        print(f"FAIL: обязательный JUnit: {exc}", flush=True)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
