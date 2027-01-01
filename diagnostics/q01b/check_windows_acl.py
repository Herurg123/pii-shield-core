"""Целевое испытание Q01b-TXT на Windows. Результат в JSON, только синтетика."""
import argparse
from contextlib import ExitStack, contextmanager
import ctypes as C
from ctypes import wintypes as W
import csv
import hashlib
from importlib.metadata import PackageNotFoundError, version
import json
import os
import platform
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

PIPELINE_SHA = "12c46e6b158c5cbc11a38965b5746ca4c384b0d2f443bd59418348947007b10b"
LOCK_SHA = "29c5c91a0e68e3e46251e6d80d7e9ff953e0b94349f4aee6d8db1afd2161a41f"
SECURITY = 0x17  # OWNER | GROUP | DACL | LABEL
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
READ_CONTROL = 0x20000
READ_DATA = 0x01  # Для каталога FILE_LIST_DIRECTORY.
DELETE = 0x10000
DELETE_CHILD = 0x40
WRITE_DATA = 0x02  # Для каталога FILE_ADD_FILE.
PROBE_SID = "S-1-5-11"  # Authenticated Users; модель доступа через это разрешение.


class Blocked(RuntimeError):
    """Нет среды или штатного способа измерить критерий."""


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def require(ok, message):
    if not ok:
        raise Blocked(message)


def bind(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = args
    return fn


def check(ok):
    if not ok:
        raise C.WinError(C.get_last_error())


def command(args, **kwargs):
    return subprocess.check_output(args, timeout=30, **kwargs)


def preflight(source, scratch, commit):
    require(os.name == "nt" and sys.implementation.name == "cpython"
            and sys.version_info[:3] == (3, 12, 16) and struct.calcsize("P") == 8
            and platform.machine().lower() in {"amd64", "x86_64"},
            "Нужен нативный Windows CPython 3.12.16 x64.")
    require(not C.WinDLL("shell32").IsUserAnAdmin(), "Нужен обычный токен без активной группы администраторов.")
    kernel = C.WinDLL("kernel32", use_last_error=True)
    name = C.create_unicode_buffer(260)
    volume = C.create_unicode_buffer(32768)
    check(kernel.GetVolumePathNameW(C.c_wchar_p(str(scratch.resolve())), volume, len(volume)))
    check(kernel.GetVolumeInformationW(volume, None, 0, None, None, None, name, len(name)))
    require(name.value.upper() == "NTFS", "Требуется NTFS для каталога синтетических данных.")
    require(not scratch.stat().st_file_attributes & 0x4000, "Контроль EFS проводится отдельно.")
    git_path = Path(os.environ["ProgramFiles"]) / "Git" / "cmd" / "git.exe"
    require(git_path.is_file(), "Не найден штатный Git for Windows.")

    def git(*args):
        return command([str(git_path), "--no-optional-locks", "-c",
                        f"safe.directory={source.as_posix()}", "-C", str(source), *args])
    require(len(commit) == 64 and all(char in "0123456789abcdef" for char in commit)
            and git("rev-parse", "--show-object-format").strip() == b"sha256"
            and git("rev-parse", "HEAD").decode().strip() == commit
            and not git("status", "--porcelain", "--untracked-files=all"),
            "Нужен точный чистый снимок движка.")
    for row in git("ls-tree", "-r", "-z", "HEAD", "--", "pii_shield").split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        raw = (source / name.decode("utf-8")).read_bytes()
        blob = hashlib.sha256(f"blob {len(raw)}\0".encode() + raw).hexdigest()
        require(mode == "100644" and kind == "blob" and oid == blob, "Несовпадение байтов модуля движка.")
    require(hashlib.sha256((source / "pii_shield/pipeline.py").read_bytes()).hexdigest() == PIPELINE_SHA,
            "Не совпал SHA-256 pipeline.py.")
    lock = (source / "requirements/windows-cp312-x64.txt").read_bytes()
    require(hashlib.sha256(lock).hexdigest() == LOCK_SHA, "Не совпал SHA-256 Windows lock.")
    for line in lock.decode().splitlines():
        if " --hash=sha256:" not in line:
            continue
        name, pin = line.split()[0].split("==")
        try:
            installed = version(name)
        except PackageNotFoundError:
            installed = None
        require(installed == pin, f"Windows-профиль не соответствует lock: {name}.")
    return git("rev-parse", "HEAD^{tree}").decode().strip()


class SidEntry(C.Structure):
    _fields_ = [("sid", C.c_void_p), ("attributes", W.DWORD)]


class Mapping(C.Structure):
    _fields_ = [(name, W.DWORD) for name in ("read", "write", "execute", "all")]


class Native:
    def __init__(self):
        api = C.WinDLL("advapi32", use_last_error=True)
        kernel = C.WinDLL("kernel32", use_last_error=True)
        ptr, pdword, phandle = C.c_void_p, C.POINTER(W.DWORD), C.POINTER(W.HANDLE)
        self.file_security = bind(api, "GetFileSecurityW", W.BOOL, W.LPCWSTR, W.DWORD, ptr, W.DWORD, pdword)
        self.handle_security = bind(api, "GetKernelObjectSecurity", W.BOOL, W.HANDLE, W.DWORD, ptr, W.DWORD, pdword)
        self.process = bind(kernel, "GetCurrentProcess", W.HANDLE)
        self.close = bind(kernel, "CloseHandle", W.BOOL, W.HANDLE)
        self.free = bind(kernel, "LocalFree", W.HANDLE, W.HANDLE)
        self.parse_sddl = bind(api, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                               W.BOOL, W.LPCWSTR, W.DWORD, C.POINTER(ptr), pdword)
        self.get_dacl = bind(api, "GetSecurityDescriptorDacl", W.BOOL, ptr,
                             C.POINTER(W.BOOL), C.POINTER(ptr), C.POINTER(W.BOOL))
        self.set_named_security = bind(api, "SetNamedSecurityInfoW", W.DWORD, W.LPWSTR,
                                       C.c_int, W.DWORD, ptr, ptr, ptr, ptr)
        self.open_token = bind(api, "OpenProcessToken", W.BOOL, W.HANDLE, W.DWORD, phandle)
        self.restrict = bind(api, "CreateRestrictedToken", W.BOOL, W.HANDLE, W.DWORD, W.DWORD, ptr,
                             W.DWORD, ptr, W.DWORD, C.POINTER(SidEntry), phandle)
        self.duplicate = bind(api, "DuplicateToken", W.BOOL, W.HANDLE, C.c_int, phandle)
        self.string_sid = bind(api, "ConvertStringSidToSidW", W.BOOL, W.LPCWSTR, C.POINTER(ptr))
        self.access = bind(api, "AccessCheck", W.BOOL, ptr, W.HANDLE, W.DWORD, C.POINTER(Mapping),
                           ptr, pdword, pdword, C.POINTER(W.BOOL))
        self.open_file = bind(kernel, "CreateFileW", W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD,
                              ptr, W.DWORD, W.DWORD, W.HANDLE)

    def set_fixture_dacl(self, path, sddl, stage):
        require(sddl.startswith("D:P("), f"{stage}: нужна защищённая DACL фикстуры.")
        descriptor = C.c_void_p()
        if not self.parse_sddl(sddl, 1, C.byref(descriptor), None):  # SDDL_REVISION_1
            raise Blocked(f"{stage}: ConvertStringSecurityDescriptorToSecurityDescriptorW: Win32 {C.get_last_error()}.")
        try:
            present, defaulted, dacl = W.BOOL(), W.BOOL(), C.c_void_p()
            if not self.get_dacl(descriptor, C.byref(present), C.byref(dacl), C.byref(defaulted)):
                raise Blocked(f"{stage}: GetSecurityDescriptorDacl: Win32 {C.get_last_error()}.")
            require(present.value and dacl.value and not defaulted.value,
                    f"{stage}: SDDL не задаёт явную DACL фикстуры.")
            # SE_FILE_OBJECT. Устанавливаем только DACL, запрещая наследование родительских ACE.
            error = self.set_named_security(str(path), 1,
                                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                            None, None, dacl, None)
            if error:
                raise Blocked(f"{stage}: SetNamedSecurityInfoW: Win32 {error}.")
        finally:
            self.free(descriptor)

    def descriptor(self, obj, by_handle=False):
        fn = self.handle_security if by_handle else self.file_security
        key = obj if by_handle else str(obj)
        size = W.DWORD()
        ok = fn(key, SECURITY, None, 0, C.byref(size))
        error = C.get_last_error()
        if ok or error != 122 or not size.value:
            raise C.WinError(error)
        data = C.create_string_buffer(size.value)
        check(fn(key, SECURITY, data, size.value, C.byref(size)))
        return data.raw[:size.value]

    @contextmanager
    def observer(self, path):
        # READ_CONTROL, общие чтение/запись/удаление, OPEN_EXISTING.
        handle = self.open_file(str(path), READ_CONTROL, 7, None, 3, 0, None)
        check(handle not in (None, C.c_void_p(-1).value))
        try:
            yield handle
        finally:
            self.close(handle)

    @contextmanager
    def probe(self):
        with ExitStack() as cleanup:
            sid = C.c_void_p()
            check(self.string_sid(PROBE_SID, C.byref(sid)))
            cleanup.callback(self.free, sid)
            source, restricted, impersonation = W.HANDLE(), W.HANDLE(), W.HANDLE()
            check(self.open_token(self.process(), 0x000A, C.byref(source)))  # QUERY | DUPLICATE
            cleanup.callback(self.close, source)
            check(self.restrict(source, 1, 0, None, 0, None, 1,
                                C.byref(SidEntry(sid, 0)), C.byref(restricted)))
            cleanup.callback(self.close, restricted)
            check(self.duplicate(restricted, 2, C.byref(impersonation)))  # SecurityImpersonation
            cleanup.callback(self.close, impersonation)
            yield impersonation

    def allowed(self, descriptor, token, right):
        mapping = Mapping(0x120089, 0x120116, 0x1200A0, 0x1F01FF)
        privileges = C.create_string_buffer(1024)
        size, granted, status = W.DWORD(len(privileges)), W.DWORD(), W.BOOL()
        check(self.access(C.create_string_buffer(descriptor), token, right, C.byref(mapping),
                          privileges, C.byref(size), C.byref(granted), C.byref(status)))
        return bool(status.value) and (granted.value & right == right)


def check_delete_child_control(root, native, token, sid):
    control = root / "delete-child-control"
    control.mkdir()
    native.set_fixture_dacl(control, f"D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;0x{DELETE_CHILD:08x};;;AU)",
                            "delete-child-control")
    require(native.allowed(native.descriptor(control), token, DELETE_CHILD),
            "Положительный контроль FILE_DELETE_CHILD не прошёл.")


def snapshot(paths):
    return tuple(hashlib.sha256(p.read_bytes()).hexdigest() for p in paths)


def expect_read_control_denial(native, path):
    try:
        native.descriptor(path)
    except OSError as exc:
        require(exc.winerror == 5, "Фикстура не даёт ожидаемый отказ READ_CONTROL.")
    else:
        raise Blocked("Фикстура не ограничила READ_CONTROL.")


def worker_sid():
    sid = next(csv.reader(command(["whoami.exe", "/user", "/fo", "csv", "/nh"],
                                  text=True, errors="replace").splitlines()))[-1]
    require(sid.startswith("S-1-") and all(p.isdigit() for p in sid[4:].split("-")), "Не получен SID запуска.")
    return sid


def exercise(root, native, token, restore, mask, sid, mode, kind, measurement=None):
    source_dir = root / "input"
    source_dir.mkdir()
    original, masked, vault = (source_dir / name for name in ("source.txt", "masked.txt", "vault.txt"))
    payload = b"Contact: synthetic-ntfs@example.invalid\r\n"
    original.write_bytes(payload)
    password = "q01b-ntfs-synthetic-only"
    mask(original, out=masked, vault_path=vault, passphrase=password)
    inputs = snapshot((original, masked, vault))
    output = root / "wide"
    output.mkdir()
    native.set_fixture_dacl(output, f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;0x00000003;;;AU)",
                            f"{mode}/{kind}/wide")
    require(all(native.allowed(native.descriptor(output), token, right) for right in (READ_DATA, WRITE_DATA)),
            "Положительный контроль широкой наследуемой DACL не прошёл.")
    if measurement is not None:
        measurement.control_probe(output)
    target = output / "result.txt"
    previous = b"synthetic old bytes"
    target.write_bytes(previous)
    identity = target.stat()
    if kind == "explicit":
        native.set_fixture_dacl(target, f"D:P(A;;FA;;;{sid})(A;;FA;;;SY)", f"{mode}/{kind}/target")
    if kind != "denied":
        expected_access = kind == "inherited"
        require(all(native.allowed(native.descriptor(target), token, right) == expected_access
                    for right in (READ_DATA, WRITE_DATA)), "Исходная DACL файла не соответствует сценарию.")

    real_open = Path.open
    real_replace = os.replace
    staging_seen, replace_seen = [], []

    def observe_open(path, *args, **kwargs):
        stream = real_open(path, *args, **kwargs)
        mode_arg = args[0] if args else kwargs.get("mode", "r")
        if (mode_arg == "w" and path.parent.parent == output
                and path.parent.name.startswith(".txt_restore_")):
            try:
                need(path.stat().st_size == 0, "Контроль staging пропустил первую запись.")
                for staged in (path.parent, path):
                    descriptor = native.descriptor(staged)
                    need(not any(native.allowed(descriptor, token, right)
                                 for right in (READ_DATA, WRITE_DATA, DELETE)),
                         "Staging доступен пробному токену до записи.")
                for parent in (output, path.parent):
                    need(not native.allowed(native.descriptor(parent), token, DELETE_CHILD),
                         "Родитель даёт пробному токену право удалить временный объект.")
                staging_seen.append(path)
            except BaseException:
                stream.close()
                raise
        return stream

    def observe_replace(staged, destination):
        if Path(destination) == target:
            need(staging_seen == [Path(staged)], "Замена без контроля временного файла.")
            replace_seen.append(destination)
        return real_replace(staged, destination)

    with native.observer(target) as old_handle:
        if kind == "denied":
            # OWNER RIGHTS исключает неявный READ_CONTROL владельца. Запись байтов остаётся доступна.
            native.set_fixture_dacl(target, f"D:P(D;;RC;;;OW)(A;;FA;;;{sid})(A;;FA;;;SY)",
                                    f"{mode}/{kind}/target")
            expect_read_control_denial(native, target)
            fd = os.open(target, os.O_WRONLY)
            os.close(fd)
        old_security = (native.descriptor(old_handle, by_handle=True)
                        if kind == "denied" else native.descriptor(target))
        with patch.object(Path, "open", observe_open), patch("os.replace", side_effect=observe_replace):
            if measurement is not None:
                returned = False
                outcome = "other_error"
                try:
                    returned = restore(masked, vault, out=target, mode=mode, passphrase=password) == (target, [])
                    outcome = "returned"
                except Exception as exc:
                    outcome = measurement.product_error(exc)
            elif kind == "denied":
                try:
                    restore(masked, vault, out=target, mode=mode, passphrase=password)
                except OSError as exc:
                    need(exc.winerror == 5, "Причина отказа отличается от Access Denied.")
                else:
                    raise AssertionError("Опубликован файл при недоступном READ_CONTROL.")
            else:
                need(restore(masked, vault, out=target, mode=mode, passphrase=password) == (target, []),
                     "Ошибочный результат восстановления.")
        if measurement is not None:
            measurement.record_product(outcome, returned, len(replace_seen), len(staging_seen) == 1)

            def read_bytes():
                try:
                    current = target.read_bytes()
                except FileNotFoundError:
                    return False, False
                return current == previous, current == payload

            def same_object():
                try:
                    return (os.path.samestat(target.stat(), identity),)
                except FileNotFoundError:
                    return (False,)

            def same_descriptor():
                try:
                    return (native.descriptor(target) == old_security,)
                except FileNotFoundError:
                    return (False,)

            measurement.record_checks(("same_bytes", "restored_bytes"), read_bytes)
            measurement.record_checks(("same_object",), same_object)
            measurement.record_checks(("same_descriptor",), same_descriptor)
            measurement.record_checks(("inputs_unchanged",), lambda: (snapshot((original, masked, vault)) == inputs,))
            measurement.record_checks(("staging_clean",), lambda: (set(output.iterdir()) == {target},))
            return
        need(len(staging_seen) == 1, "Отсутствует контроль staging до записи.")
        if kind == "denied":
            need(not replace_seen and target.read_bytes() == previous, "Изменён прежний результат при отказе.")
            need(os.path.samestat(target.stat(), identity), "Изменён файловый объект при отказе.")
            expect_read_control_denial(native, target)
            # Снятый заранее дескриптор остаётся доступен через исходный handle.
            need(native.descriptor(old_handle, by_handle=True) == old_security, "Изменились прежние права.")
        else:
            need(replace_seen == [target] and target.read_bytes() == payload, "Замена или точность не подтверждены.")
            need(native.descriptor(target) == old_security, "Дескриптор итогового пути отличается.")
    need(snapshot((original, masked, vault)) == inputs and set(output.iterdir()) == {target},
         "Изменены входы или остались временные файлы.")
    return {"mode": mode, "case": kind, "status": "PASS", "staging": "before_first_write"}


def unique_json_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"Дублирующееся поле JSON: {key}.")
        result[key] = value
    return result


def validate_report(path, commit, tree, worker_exit):
    report = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_json_keys)
    require(isinstance(report, dict) and report.get("commit") == commit,
            "Отчёт не привязан к commit рабочего снимка.")
    if worker_exit == 1 and report.get("status") == "FAIL":
        return 1
    require(worker_exit == 0 and report.get("status") == "PASS",
            "Статус отчёта и код завершения не подтверждают успех.")
    require(report.get("tree") == tree, "Дерево отчёта не совпадает с деревом checkout.")
    profile = report.get("python")
    require(profile == {"implementation": "cpython", "version": [3, 12, 16], "architecture": "x64"}
            and all(type(part) is int for part in profile["version"]),
            "Отчёт не подтверждает CPython 3.12.16 x64.")
    require(report.get("delete_child_control") == "PASS",
            "В отчёте нет положительного контроля FILE_DELETE_CHILD.")
    rows = report.get("results")
    require(isinstance(rows, list) and len(rows) == 6, "Нужны шесть результатов.")
    remaining = {(mode, kind) for mode in ("sequential", "canonical")
                 for kind in ("inherited", "explicit", "denied")}
    for row in rows:
        require(isinstance(row, dict) and row.get("status") == "PASS"
                and row.get("staging") == "before_first_write"
                and isinstance(row.get("mode"), str) and isinstance(row.get("case"), str),
                "Неполная строка результата или отсутствует контроль до первой записи.")
        pair = row["mode"], row["case"]
        require(pair in remaining, "Неожиданное или повторное сочетание режим/сценарий.")
        remaining.remove(pair)
    return 0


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
    if args.validate_report is not None:
        if args.tree is None or args.worker_exit is None:
            parser.error("--validate-report требует --tree и --worker-exit.")
        try:
            return validate_report(args.validate_report, args.commit, args.tree, args.worker_exit)
        except (Blocked, ValueError, OSError) as exc:
            print(f"BLOCKED: {exc}", file=sys.stderr)
            return 2
    if args.source is None:
        parser.error("--scratch требует --source.")
    source, scratch = args.source.resolve(), args.scratch.resolve()
    rows = []
    try:
        try:
            tree = preflight(source, scratch, args.commit)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Blocked(f"Не удалось подтвердить среду: {exc}") from exc
        sys.path.insert(0, str(source))
        from pii_shield import mask_document, unmask_document
        sid = worker_sid()
        native = Native()
        with tempfile.TemporaryDirectory(prefix="q01b-ntfs-", dir=scratch) as work, native.probe() as token:
            check_delete_child_control(Path(work), native, token, sid)
            for mode in ("sequential", "canonical"):
                for kind in ("inherited", "explicit", "denied"):
                    root = Path(work) / f"{mode}-{kind}"
                    root.mkdir()
                    rows.append(exercise(root, native, token, unmask_document, mask_document, sid, mode, kind))
    except Blocked as exc:
        print(json.dumps({"status": "BLOCKED", "commit": args.commit, "results": rows, "reason": str(exc)}))
        return 2
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "commit": args.commit, "results": rows, "reason": str(exc)}))
        return 1
    profile = {"implementation": sys.implementation.name, "version": list(sys.version_info[:3]),
               "architecture": "x64"}  # Подтверждено preflight: x86-64 и 64-битные указатели.
    print(json.dumps({"status": "PASS", "commit": args.commit, "tree": tree, "python": profile,
                      "delete_child_control": "PASS",
                      "scope": "synthetic NTFS on CPython 3.12.16 x64; EFS excluded", "results": rows}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
