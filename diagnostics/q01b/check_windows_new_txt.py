"""Приёмка сохранения TXT под новым именем, только синтетические данные."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from unittest.mock import patch


PIPELINE_SHA = "5d1178bff685918d19e99adb1af041d8046b0b027b975c4c33fb2863206e3d0b"
WINDOWS_TXT_SHA = "da34a78b4e6f8ed5c9b136d4f78cbdb77213986ee5eb7d1fa66be0c301064545"
CASES = ("existing_sequential", "existing_canonical", "new", "collision", "private_residue", "open_directory")
PROFILE = {"implementation": "cpython", "version": [3, 12, 16], "architecture": "x64"}


def validate(path, commit, tree, exit_code, unique_keys):
    report = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
    if type(report) is not dict or type(exit_code) is not int or type(commit) is not str:
        return 2
    if exit_code == 1:
        if (set(report) == {"status", "commit", "cases", "reason"}
                and report["status"] == "FAIL" and report["commit"] == commit
                and type(report["cases"]) is list and report["cases"] == list(CASES[:len(report["cases"])])
                and type(report["reason"]) is str and report["reason"].strip()):
            return 1
        return 2
    if exit_code != 0 or type(tree) is not str:
        return 2
    profile = report.get("python")
    if type(profile) is not dict:
        return 2
    version = profile.get("version")
    if type(version) is not list or len(version) != 3 or any(type(part) is not int for part in version):
        return 2
    expected = {"status": "PASS", "commit": commit, "tree": tree, "python": PROFILE, "cases": list(CASES)}
    return 0 if report == expected else 2


def run_cases(root, base, probes, native, token, sid, mask, restore, windows_txt, rows):
    need = base["need"]
    source, masked, vault = (root / name for name in ("source.txt", "masked.txt", "vault.txt"))
    payload = b"Contact: synthetic-new-txt@example.invalid\r\n"
    source.write_bytes(payload)
    password = "q01b-new-file-synthetic-only"
    mask(source, out=masked, vault_path=vault, passphrase=password)
    inputs = base["snapshot"]((source, masked, vault))
    output, wide = root / "closed", root / "wide"
    output.mkdir()
    wide.mkdir()
    native.set_fixture_dacl(output, f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)", "closed")
    native.set_fixture_dacl(wide, f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;0x00100083;;;AU)", "wide")
    # Положительный контроль того же токена. Включает служебные права CreateFileW.
    probes["Measurement"](native, token, sid).control_probe(wide)

    def rejected(target, mode, message, *, input_path=masked):
        try:
            restore(input_path, vault, out=target, mode=mode, passphrase=password)
        except ValueError as exc:
            need(message in str(exc), "Получена другая причина отказа.")
        else:
            raise AssertionError("Операция ошибочно вернула успех.")

    def private_bytes(path):
        descriptor = native.descriptor(path)
        need(not any(native.allowed(descriptor, token, right) for right in probes["RIGHTS"].values()),
             "DACL открывает доступ пробному токену.")
        need(all(not value["opened"] and value["win32"] == 5
                 for value in probes["open_under_probe"](native, token, path).values()),
             "Закрытие handle открыло доступ к содержимому.")

    existing = output / "existing.txt"
    existing.write_bytes(b"old")
    identity, security = existing.stat(), native.descriptor(existing)
    for mode in ("sequential", "canonical"):
        with patch.object(windows_txt._WindowsFiles, "create_stage", side_effect=AssertionError("Создан staging")):
            rejected(existing, mode, "Перезапись TXT")
        if mode == "sequential":
            masked_markdown = masked.with_suffix(".md")
            masked_markdown.write_bytes(masked.read_bytes())
            try:
                with patch.object(tempfile, "TemporaryDirectory", side_effect=AssertionError("Создан staging")):
                    rejected(existing.with_name(existing.name + "."), mode, "оканчивается",
                             input_path=masked_markdown)
                    rejected(output / "uncreated.txt", mode, "оканчивается",
                             input_path=masked.with_name(masked.name + " "))
            finally:
                masked_markdown.unlink()
        need(os.path.samestat(identity, existing.stat()) and existing.read_bytes() == b"old"
             and native.descriptor(existing) == security and set(output.iterdir()) == {existing},
             "Существующий файл или каталог изменён при отказе.")
        rows.append("existing_" + mode)

    target = output / "new.txt"
    need(restore(masked, vault, out=target, passphrase=password) == (target, [])
         and target.read_bytes() == payload and set(output.iterdir()) == {existing, target},
         "Сохранение под выбранным новым именем не подтверждено.")
    private_bytes(target)
    rows.append("new")

    collision = output / "collision.txt"
    original_rename = windows_txt.os.rename

    def collide(staged, destination):
        destination.write_bytes(b"collision")
        return original_rename(staged, destination)

    with patch.object(windows_txt.os, "rename", side_effect=collide):
        rejected(collision, "canonical", "Перезапись TXT")
    need(collision.read_bytes() == b"collision" and set(output.iterdir()) == {existing, target, collision},
         "Коллизия изменила занятый путь или оставила staging.")
    rows.append("collision")

    failure = output / "failure.txt"
    residues = []
    real_unlink = Path.unlink

    def refuse_rename(staged, destination):
        residues.append(staged)
        raise OSError("Искусственный отказ публикации")

    def refuse_unlink(path, *args, **kwargs):
        if path in residues:
            raise PermissionError("Искусственный отказ очистки")
        return real_unlink(path, *args, **kwargs)

    with patch.object(windows_txt.os, "rename", side_effect=refuse_rename), patch.object(Path, "unlink", refuse_unlink):
        rejected(failure, "canonical", "Не удалось сохранить новый TXT")
    need(len(residues) == 1 and not failure.exists() and residues[0].read_bytes() == payload,
         "Не получена закрытая синтетическая фикстура после отказа очистки.")
    private_bytes(residues[0])  # Продуктовый handle уже закрыт.
    residues[0].unlink()
    need(set(output.iterdir()) == {existing, target, collision}, "Временные файлы не очищены.")
    rows.append("private_residue")

    with patch.object(windows_txt._WindowsFiles, "create_stage", side_effect=AssertionError("Создан staging")):
        rejected(wide / "new.txt", "sequential", "Выберите закрытый")
    need(not tuple(wide.iterdir()) and base["snapshot"]((source, masked, vault)) == inputs,
         "Изменены входы или оставлен файл в открытом каталоге.")
    rows.append("open_directory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--commit", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--scratch", type=Path)
    mode.add_argument("--validate-report", type=Path)
    parser.add_argument("--tree")
    parser.add_argument("--worker-exit", type=int)
    args = parser.parse_args()
    base = runpy.run_path(str(Path(__file__).with_name("check_windows_acl.py")))
    if args.validate_report is not None:
        try:
            return validate(args.validate_report, args.commit, args.tree, args.worker_exit, base["unique_json_keys"])
        except (base["Blocked"], OSError, ValueError, TypeError):
            return 2
    if args.source is None:
        parser.error("--scratch требует --source.")
    source, scratch = args.source.resolve(), args.scratch.resolve()
    rows = []
    try:
        try:
            preflight = base["preflight"]
            preflight.__globals__["PIPELINE_SHA"] = PIPELINE_SHA
            tree = preflight(source, scratch, args.commit)
            base["require"](hashlib.sha256((source / "pii_shield/_windows_txt.py").read_bytes()).hexdigest()
                            == WINDOWS_TXT_SHA, "Не совпал SHA-256 _windows_txt.py.")
        except (OSError, subprocess.SubprocessError) as exc:
            raise base["Blocked"]("Не удалось подтвердить снимок или среду.") from exc
        sys.path.insert(0, str(source))
        from pii_shield import _windows_txt, mask_document, unmask_document

        native = base["Native"]()
        probes = runpy.run_path(str(Path(__file__).with_name("measure_windows_acl.py")))
        with tempfile.TemporaryDirectory(prefix="q01b-new-txt-", dir=scratch) as root, native.probe() as token:
            run_cases(Path(root), base, probes, native, token, base["worker_sid"](),
                      mask_document, unmask_document, _windows_txt, rows)
    except base["Blocked"] as exc:
        print(json.dumps({"status": "BLOCKED", "commit": args.commit, "cases": rows, "reason": str(exc)}))
        return 2
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "commit": args.commit, "cases": rows, "reason": str(exc)}))
        return 1
    print(json.dumps({"status": "PASS", "commit": args.commit, "tree": tree, "python": PROFILE, "cases": rows}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
