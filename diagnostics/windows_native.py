"""Нативный обход открытых исходников Core и Desktop на NTFS."""
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tempfile
import zipfile


SOURCES = {
    "core": (
        "https://github.com/Herurg123/pii-shield-core.git",
        "059be7888be755a6efe42e78688aa67af7457da0d86f32ef3da947e0645dc45f",
        "760ca88be86e23c5ced3f9f2023540942d6f6d33fabbde486b43abd45fd72260", 97, 1209089,
    ),
    "desktop": (
        "https://github.com/Herurg123/pii-shield-desktop.git",
        "454f7efc50c6cfdcc3ea9256f00a03a42aa62f4db342fdfbe8b5af108690b9d0",
        "b1c84b7301a385df49d00c4812f7f00e149fcac02b04a5f318a9663d24c9d7ce", 220, 2435313,
    ),
}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def ntfs_volume(path):
    need(os.name == "nt", "Требуется нативный Windows")
    volume = ctypes.create_unicode_buffer(32768)
    name = ctypes.create_unicode_buffer(260)
    kernel = ctypes.windll.kernel32
    need(kernel.GetVolumePathNameW(ctypes.c_wchar_p(str(path)), volume, len(volume))
         and kernel.GetVolumeInformationW(volume, None, 0, None, None, None, name, len(name))
         and name.value.upper() == "NTFS", "Требуется NTFS")


def git(path, *args):
    return subprocess.check_output(
        ["git", "-c", "credential.helper=", "-C", str(path), *args], timeout=120
    )


def unpack(raw, target, expected):
    target.mkdir()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        seen = set()
        for item in archive.infolist():
            if item.is_dir():
                continue
            name = item.orig_filename
            need(name in expected and name not in seen and item.file_size <= expected[name]["bytes"],
                 "Неожиданный файл в публичном архиве")
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as file:
                file.write(archive.read(item))
            seen.add(name)
    need(seen == expected.keys(), "Неполный публичный архив")


def snapshot(temp, role, source):
    url, commit, tree, count, size = source
    repository = temp / (role + "-git")
    repository.mkdir()
    git(repository, "init", "--object-format=sha256")
    git(repository, "fetch", "--depth=1", url, commit)
    need(git(repository, "rev-parse", "FETCH_HEAD").decode().strip() == commit
         and git(repository, "rev-parse", "FETCH_HEAD^{tree}").decode().strip() == tree,
         "Публичный commit/tree не совпал")
    expected = {}
    aliases = set()
    for entry in filter(None, git(repository, "ls-tree", "-r", "-l", "-z", tree).split(b"\0")):
        meta, raw_name = entry.split(b"\t", 1)
        mode, kind, oid, length = meta.decode().split()
        name = raw_name.decode("utf-8")
        need(mode == "100644" and kind == "blob" and name.casefold() not in aliases
             and all(part not in {"", ".", "..", ".git"} and ":" not in part and "\\" not in part
                     for part in name.casefold().split("/")), "Некорректный путь или режим в Git")
        expected[name] = {"oid": oid, "bytes": int(length)}
        aliases.add(name.casefold())
    need(len(expected) == count and sum(pin["bytes"] for pin in expected.values()) == size,
         "Состав исходников отличается от закреплённого")
    root = temp / role
    unpack(git(repository, "archive", "--format=zip", tree), root, expected)
    return root, expected


def native_stat(path):
    item = path.lstat()
    need(not getattr(item, "st_file_attributes", 0) & 0x400
         and not stat.S_ISLNK(item.st_mode), "Точка повторной обработки")
    return item


def scan(root, expected):
    for path in [*root.parents, root]:
        need(stat.S_ISDIR(native_stat(path).st_mode), "Корень или предок не является каталогом")
    expected_dirs = {p.as_posix() for name in expected for p in PurePosixPath(name).parents
                     if p != PurePosixPath(".")}
    files = {}
    dirs = set()
    for directory, children, names in os.walk(root, followlinks=False):
        for name in children:
            p = Path(directory) / name
            need(stat.S_ISDIR(native_stat(p).st_mode), "Необычный тип каталога")
            dirs.add(p.relative_to(root).as_posix())
        for name in names:
            p = Path(directory) / name
            rel = p.relative_to(root).as_posix()
            before = native_stat(p)
            need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "Необычный файл или жёсткая ссылка")
            need(rel in expected and before.st_size == expected[rel]["bytes"], "Неожиданный путь или размер")
            content = p.read_bytes()
            after = native_stat(p)
            need((before.st_ino, before.st_size, before.st_mtime_ns) ==
                 (after.st_ino, after.st_size, after.st_mtime_ns), "Нестабильный файл")
            oid = hashlib.sha256(f"blob {len(content)}\0".encode() + content).hexdigest()
            need(oid == expected[rel]["oid"], "Байты файла отличаются от Git")
            files[rel] = {"oid": oid, "bytes": len(content), "executable": None}
    need(files.keys() == expected.keys() and dirs == expected_dirs, "Неполный нативный обход")
    return files


def must_block(root, expected, reason):
    try:
        scan(root, expected)
    except ValueError as exc:
        need(str(exc) == reason, "Неожиданная причина отказа")
    else:
        raise ValueError("Ожидаемый отказ не получен")


def controls(temp):
    root = temp / "control"
    sub = root / "sub"
    sub.mkdir(parents=True)
    file = sub / "sample.txt"
    file.write_bytes(b"synthetic")
    oid = hashlib.sha256(b"blob 9\0synthetic").hexdigest()
    pin = {"sub/sample.txt": {"oid": oid, "bytes": 9}}
    scan(root, pin)
    alias = temp / "alias.txt"
    os.link(file, alias)
    try:
        must_block(root, pin, "Необычный файл или жёсткая ссылка")
    finally:
        alias.unlink()
    junction = temp / "junction"
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(root)],
                   check=True, timeout=30)
    try:
        must_block(junction, pin, "Точка повторной обработки")
        must_block(junction / "sub", {"sample.txt": pin["sub/sample.txt"]}, "Точка повторной обработки")
    finally:
        junction.rmdir()
    scan(root, pin)
    return {"clean_before_and_after": True, "hardlink": "rejected",
            "junction_root": "rejected", "junction_ancestor": "rejected"}


def main():
    with tempfile.TemporaryDirectory(prefix="native-", dir=os.environ.get("RUNNER_TEMP")) as folder:
        temp = Path(folder)
        ntfs_volume(temp)
        result = {"scope": "public", "filesystem": "NTFS", "sources": {}}
        for role, source in SOURCES.items():
            root, expected = snapshot(temp, role, source)
            first = scan(root, expected)
            need(first == scan(root, expected), "Два обхода не совпали")
            raw = json.dumps(first, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            result["sources"][role] = {"commit": source[1], "tree": source[2], "files": len(first),
                                       "bytes": sum(x["bytes"] for x in first.values()),
                                       "catalog_sha256": hashlib.sha256(raw).hexdigest(),
                                       "git_mode": "100644", "native_executable": None}
        result["controls"] = controls(temp)
        print("PUBLIC_WINDOWS_NATIVE_PASS " + json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
