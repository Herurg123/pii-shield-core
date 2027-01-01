"""Одно измерение дескрипторов NTFS на синтетике."""

import argparse
import ctypes as C
from ctypes import wintypes as W
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import struct
import sys
import tempfile
from unittest.mock import patch


base = runpy.run_path(str(Path(__file__).with_name("check_windows_acl.py")))
POINTS = ("original", "staging_before", "staging_after")
RIGHTS = {"read": 1, "write": 2, "delete": 0x10000}
PROFILE = {"implementation": "cpython", "version": [3, 12, 16], "architecture": "x64",
           "filesystem": "NTFS", "administrator": False}
COMPONENTS = ("revision", "resource_manager", "control", "owner", "group", "dacl", "label_acl")
OBJECT_ACE = {5, 6, 7, 8, 11, 12, 15, 16}
SIMPLE_ACE = {0, 1, 2, 3, 9, 10, 13, 14, 17, 18, 19, 20, 21}
PLAIN_ACE = {0, 1, 2, 3, 5, 6, 7, 8, 17}
CHECKS = ("same_bytes", "same_object", "same_descriptor", "inputs_unchanged", "staging_clean", "restored_bytes")
STAGES = {"preflight", "delete_child_control", "scenario", "completeness"}
MISMATCH = "Не удалось сохранить дескриптор доступа результата TXT"


def digest(raw):
    return sha256(raw).hexdigest()


def need(condition):
    if not condition:
        raise ValueError("Неполное или недостоверное измерение.")


def sid_end(raw, offset, limit):
    need(0 <= offset <= limit - 8 and raw[offset] == 1 and raw[offset + 1] <= 15)
    end = offset + 8 + 4 * raw[offset + 1]
    need(end <= limit)
    return end


def describe(raw, roles):
    """Читает self-relative формат, сохраняя порядок ACE и неизвестные данные."""
    need(len(raw) >= 20)
    revision, rm, control, owner, group, label, dacl = struct.unpack_from("<BBH4I", raw)
    need(revision == 1 and control & 0x8000)
    ranges = [(0, 20)]
    layout = {}

    def role(value):
        return roles.setdefault(value, f"sid-{len(roles) + 1}")

    def span(name, offset, end):
        need(offset >= 20 and offset % 4 == 0 and end <= len(raw))
        ranges.append((offset, end))
        layout[name] = {"offset": offset, "length": end - offset}

    def sid(name, offset):
        if not offset:
            return None
        end = sid_end(raw, offset, len(raw))
        span(name, offset, end)
        return role(raw[offset:end])

    def acl(name, offset, present):
        if not offset:
            return {"state": "null" if present else "absent"}
        need(present and 20 <= offset <= len(raw) - 8)
        rev, pad1, length, count, pad2 = struct.unpack_from("<BBHHH", raw, offset)
        end = offset + length
        need(length >= 8 and length % 4 == 0)
        span(name, offset, end)
        cursor = offset + 8
        entries = []
        for _ in range(count):
            need(cursor + 4 <= end)
            kind, flags, size = struct.unpack_from("<BBH", raw, cursor)
            need(size >= 4 and size % 4 == 0 and cursor + size <= end)
            ace = raw[cursor:cursor + size]
            cursor += size
            item = {"type": kind, "flags": flags, "mask": None, "sid": None,
                    "object": None, "data": None, "known": False}
            if kind in SIMPLE_ACE | OBJECT_ACE:
                need(size >= 8)
                item["mask"] = struct.unpack_from("<I", ace, 4)[0]
                pos = 8
                if kind in OBJECT_ACE:
                    need(size >= 12)
                    obj = struct.unpack_from("<I", ace, 8)[0]
                    if obj & ~3:
                        item["data"] = digest(ace)
                        entries.append(item)
                        continue
                    pos = 12 + 16 * ((obj & 1 != 0) + (obj & 2 != 0))
                    item["object"] = {"flags": obj, "guids_sha256": digest(ace[12:pos])}
                last = sid_end(ace, pos, len(ace))
                item["sid"] = role(ace[pos:last])
                data = ace[last:]
                item["data"] = digest(data) if data else None
                item["known"] = known_ace(item)
            else:
                item["data"] = digest(ace)
            entries.append(item)
        layout[name].update(pad1=pad1, pad2=pad2, padding_length=end - cursor,
                            padding_sha256=digest(raw[cursor:end]))
        return {"state": "present" if entries else "empty", "revision": rev, "aces": entries}

    parts = {"revision": revision, "resource_manager": rm if control & 0x4000 else None,
             "control": control, "owner": sid("owner", owner), "group": sid("group", group),
             "dacl": acl("dacl", dacl, control & 4), "label_acl": acl("label_acl", label, control & 16)}
    gaps = []
    end = 0
    for start, stop in sorted(ranges):
        need(end <= start)
        if end < start:
            gaps.append({"offset": end, "length": start - end, "sha256": digest(raw[end:start])})
        end = stop
    if end < len(raw):
        gaps.append({"offset": end, "length": len(raw) - end, "sha256": digest(raw[end:])})
    if not control & 0x4000:
        layout["reserved_header"] = rm
    layout["gaps"] = gaps
    return {"sha256": digest(raw), "size": len(raw), "parts": parts, "layout": layout,
            "known": known_parts(parts)}


def known_ace(ace):
    kind = ace["type"]
    return (kind in PLAIN_ACE and ace["data"] is None and not ace["flags"] & ~0xDF
            and (kind != 17 or not ace["mask"] & ~7))


def known_parts(parts):
    return not parts["control"] & 0x00C0 and all(
        parts[name].get("revision", 2) in (2, 4)
        and all(ace["known"] and (ace["type"] == 17) == (name == "label_acl")
                for ace in parts[name].get("aces", ()))
        for name in ("dacl", "label_acl")
    )


def comparison(left, right):
    different = [name for name in COMPONENTS if left["parts"][name] != right["parts"][name]]
    same_bytes = left["sha256"] == right["sha256"]
    same_layout = left["layout"] == right["layout"]
    return {"different": different, "same_bytes": same_bytes, "same_layout": same_layout,
            "representation_only": (not same_bytes and not same_layout and not different
                                    and left["known"] and right["known"])}


def open_under_probe(native, token, path):
    api = C.WinDLL("advapi32", use_last_error=True)
    set_thread = base["bind"](api, "SetThreadToken", W.BOOL, C.POINTER(W.HANDLE), W.HANDLE)
    revert = base["bind"](api, "RevertToSelf", W.BOOL)
    base["check"](set_thread(None, token))
    try:
        results = {}
        for label, access in RIGHTS.items():
            # OPEN_EXISTING, общий доступ 7, без операций над содержимым.
            handle = native.open_file(str(path), access, 7, None, 3, 0, None)
            if handle in (None, C.c_void_p(-1).value):
                error = C.get_last_error()
                results[label] = {"opened": False, "win32": error}
            else:
                base["check"](native.close(handle))
                results[label] = {"opened": True, "win32": 0}
        return results
    finally:
        if not revert():
            # Прекращаем процесс, если восстановить исходный токен не удалось.
            os._exit(2)


def measured_access(native, token, raw, path):
    return {**{name: native.allowed(raw, token, flag) for name, flag in RIGHTS.items()},
            "parent_delete_child": native.allowed(native.descriptor(path.parent), token, 0x40)}


class Measurement:
    def __init__(self, native, token, sid):
        self.native, self.token, self.sid = native, token, sid
        self.roles, self.points, self.access = {}, {}, {}
        self.control = None
        self.path_probe = None
        self.errors = {}
        self.helper_calls = 0
        self.product = None
        self.staging = "unconfirmed"

    def record_product(self, outcome, returned, replace_calls, staging_seen):
        self.staging = "before_first_write" if staging_seen else "unconfirmed"
        self.product = {"outcome": outcome, "replace_calls": replace_calls, "returned_expected": returned,
                        "checks": dict.fromkeys(CHECKS), "check_errors": dict.fromkeys(CHECKS)}

    def record_checks(self, names, read):
        try:
            values = dict(zip(names, read(), strict=True))
            self.product["checks"].update(values)
            for name in values:
                del self.product["check_errors"][name]
        except OSError as exc:
            self.product["check_errors"].update(dict.fromkeys(names, win32_code(exc)))

    @staticmethod
    def product_error(exc):
        if type(exc) is PermissionError and exc.args == (MISMATCH,):
            return "descriptor_mismatch"
        return "other_error"

    def control_probe(self, output):
        path = output / "probe-control.txt"
        path.touch(exist_ok=False)
        try:
            self.native.set_fixture_dacl(path, f"D:P(A;;FA;;;{self.sid})(A;;FA;;;SY)(A;;0x00110083;;;AU)",
                                         "path-probe-control")
            self.control = open_under_probe(self.native, self.token, path)
            need(all(item["opened"] for item in self.control.values()))
        finally:
            path.unlink()

    def capture(self, name, path):
        raw = self.native.descriptor(path)
        self.points[name] = describe(raw, self.roles)
        self.access[name] = measured_access(self.native, self.token, raw, path)

    def before(self, target, interim):
        try:
            self.capture("original", target)
            self.capture("staging_before", interim)
        except Exception as exc:
            self.errors["before"] = win32_code(exc)

    def after(self, interim):
        try:
            self.capture("staging_after", interim)
            self.path_probe = open_under_probe(self.native, self.token, interim)
        except Exception as exc:
            self.errors["after"] = win32_code(exc)


def observe_helper(measurement, helper, target, interim, info):
    measurement.helper_calls += 1
    measurement.before(target, interim)
    try:
        return helper(target, interim, info)
    finally:
        measurement.after(interim)


def uint(value, maximum=0xFFFFFFFF):
    return type(value) is int and 0 <= value <= maximum


def win32_code(exc):
    code = getattr(exc, "winerror", None)
    return code if uint(code) else None


def keys(value, expected, *, partial=False):
    need(type(value) is dict)
    need(set(value) <= set(expected) if partial else set(value) == set(expected))


def validate_probe(value, complete, control=False):
    keys(value, RIGHTS)
    for item in value.values():
        keys(item, {"opened", "win32"})
        opened, code = item["opened"], item["win32"]
        need(type(opened) is bool and uint(code) and opened == (code == 0))
        if complete:
            need(opened or (not control and code == 5))


def is_sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def is_role(value):
    return isinstance(value, str) and re.fullmatch(r"sid-[1-9][0-9]{0,8}", value) is not None


def validate_ace(ace):
    keys(ace, {"type", "flags", "mask", "sid", "object", "data", "known"})
    kind, obj, data = ace["type"], ace["object"], ace["data"]
    need(uint(kind, 255) and uint(ace["flags"], 255) and type(ace["known"]) is bool)
    need(data is None or is_sha(data))
    if kind in SIMPLE_ACE | OBJECT_ACE:
        need(uint(ace["mask"]))
        if kind in OBJECT_ACE and obj is None:
            need(ace["sid"] is None and is_sha(data))
        else:
            need(is_role(ace["sid"]))
            if kind in OBJECT_ACE:
                keys(obj, {"flags", "guids_sha256"})
                need(uint(obj["flags"], 3) and is_sha(obj["guids_sha256"]))
            else:
                need(obj is None)
    else:
        need(ace["mask"] is None and ace["sid"] is None and obj is None and is_sha(data))
    need(ace["known"] == known_ace(ace))


def validate_point(point):
    keys(point, {"sha256", "size", "parts", "layout", "known"})
    size, parts, layout = point["size"], point["parts"], point["layout"]
    need(is_sha(point["sha256"]) and uint(size) and size >= 20 and type(point["known"]) is bool)
    keys(parts, COMPONENTS)
    control, rm = parts["control"], parts["resource_manager"]
    need(type(parts["revision"]) is int and parts["revision"] == 1 and uint(control, 65535) and control & 0x8000)
    need(uint(rm, 255) if control & 0x4000 else rm is None)
    layout_keys = {"gaps"}
    if not control & 0x4000:
        layout_keys.add("reserved_header")
        need(uint(layout["reserved_header"], 255))
    ranges = [(0, 20)]
    for name in ("owner", "group"):
        role = parts[name]
        need(role is None or is_role(role))
        if role is not None:
            layout_keys.add(name)
            item = layout[name]
            keys(item, {"offset", "length"})
            need(uint(item["length"], 68) and item["length"] >= 8)
            add_range(ranges, item, size)
    for name, flag in (("dacl", 4), ("label_acl", 16)):
        acl = parts[name]
        state = acl["state"]
        if state in ("absent", "null"):
            keys(acl, {"state"})
            need(bool(control & flag) == (state == "null"))
            continue
        keys(acl, {"state", "revision", "aces"})
        need(state in ("empty", "present") and control & flag and uint(acl["revision"], 255)
             and type(acl["aces"]) is list and bool(acl["aces"]) == (state == "present"))
        min_length = 8  # Заголовок ACL.
        for ace in acl["aces"]:
            validate_ace(ace)
            if ace["sid"] is not None:
                min_length += 16  # Заголовок ACE, маска и минимальный SID.
                if ace["object"] is not None:
                    flags = ace["object"]["flags"]
                    min_length += 4 + 16 * flags.bit_count()
                if ace["data"] is not None:
                    min_length += 4  # Непустые данные и выравнивание ACE.
            elif ace["type"] in OBJECT_ACE:
                min_length += 12  # Заголовок, маска и непрозрачные флаги объекта.
            else:
                min_length += 4  # Заголовок непрозрачной ACE.
        layout_keys.add(name)
        item = layout[name]
        keys(item, {"offset", "length", "pad1", "pad2", "padding_length", "padding_sha256"})
        need(uint(item["length"], 65535) and uint(item["pad1"], 255) and uint(item["pad2"], 65535)
             and uint(item["padding_length"], item["length"] - min_length)
             and item["padding_length"] % 4 == 0 and is_sha(item["padding_sha256"])
             and (item["padding_length"] > 0 or item["padding_sha256"] == digest(b"")))
        add_range(ranges, item, size)
    keys(layout, layout_keys)
    need(type(layout["gaps"]) is list)
    expected_gaps = []
    end = 0
    for start, stop in sorted(ranges):
        need(start >= end)
        if start > end:
            expected_gaps.append((end, start - end))
        end = stop
    if end < size:
        expected_gaps.append((end, size - end))
    actual_gaps = []
    for gap in layout["gaps"]:
        keys(gap, {"offset", "length", "sha256"})
        need(uint(gap["offset"], size) and uint(gap["length"], size) and is_sha(gap["sha256"]))
        actual_gaps.append((gap["offset"], gap["length"]))
    need(actual_gaps == expected_gaps and point["known"] == known_parts(parts))


def add_range(ranges, item, size):
    start, length = item["offset"], item["length"]
    need(uint(start, size) and start >= 20 and start % 4 == 0 and length % 4 == 0 and start + length <= size)
    ranges.append((start, start + length))


def validate_product(product, complete, before, after):
    keys(product, {"outcome", "replace_calls", "returned_expected", "checks", "check_errors"})
    outcome, count, returned = product["outcome"], product["replace_calls"], product["returned_expected"]
    need(outcome in ("descriptor_mismatch", "returned", "other_error") and uint(count)
         and type(returned) is bool and (outcome == "returned" or not returned))
    need(outcome != "descriptor_mismatch" or count == 0)
    checks, errors = product["checks"], product["check_errors"]
    keys(checks, CHECKS)
    keys(errors, (name for name, answer in checks.items() if answer is None))
    need(all(answer is None or type(answer) is bool for answer in checks.values())
         and all(value is None or uint(value) for value in errors.values())
         and not (checks["same_bytes"] is True and checks["restored_bytes"] is True))
    if complete:
        need(not errors)
        if outcome == "descriptor_mismatch":
            need(not before["same_bytes"] and not after["same_bytes"])
        else:
            need(outcome == "returned" and count == 1 and after["same_bytes"])


def validate(report, commit, tree, code):
    keys(report, {"status", "reason", "win32", "commit", "tree", "profile", "case", "delete_child_control",
                  "staging", "helper_calls", "observation_errors", "points", "access", "path_control",
                  "staging_path", "comparison", "transfer", "product"})
    complete = report["status"] == "MEASUREMENT_COMPLETE"
    need((complete and code == 0) or (report["status"] == "MEASUREMENT_BLOCKED" and code == 2))
    need(report["commit"] == commit and is_sha(commit) and is_sha(tree)
         and (report["tree"] == tree or (not complete and report["tree"] is None)))
    profile = report["profile"]
    if profile is not None:
        keys(profile, PROFILE)
        need(profile == PROFILE and profile["administrator"] is False
             and type(profile["version"]) is list and all(type(part) is int for part in profile["version"]))
    need((report["tree"] is None) == (profile is None))
    need(report["case"] == "sequential/inherited" and uint(report["helper_calls"])
         and report["delete_child_control"] in (None, "PASS")
         and report["staging"] in ("before_first_write", "unconfirmed"))
    errors = report["observation_errors"]
    keys(errors, {"before", "after"}, partial=True)
    need(all(value is None or uint(value) for value in errors.values()))
    points, access = report["points"], report["access"]
    keys(points, POINTS, partial=not complete)
    keys(access, points, partial=not complete)
    by_digest = {}
    for point in points.values():
        validate_point(point)
        need(by_digest.setdefault(point["sha256"], point) == point)
    for value in access.values():
        keys(value, set(RIGHTS) | {"parent_delete_child"})
        need(all(type(answer) is bool for answer in value.values()))
    for name in ("path_control", "staging_path"):
        if complete or report[name] is not None:
            validate_probe(report[name], complete, control=name == "path_control")
    observed = {name: comparison(points["original"], points[name]) for name in POINTS[1:]
                if "original" in points and name in points}
    need(report["comparison"] == observed and all(
        type(row[flag]) is bool for row in report["comparison"].values()
        for flag in ("same_bytes", "same_layout", "representation_only")))
    product = report["product"]
    before, after = observed.get("staging_before"), observed.get("staging_after")
    transfer = None
    if before is not None and product is not None and product["outcome"] in ("returned", "descriptor_mismatch"):
        transfer = "skipped_equal" if before["same_bytes"] else "applied"
    need(report["transfer"] == transfer)
    if product is not None or complete:
        validate_product(product, complete, before, after)
    if report["staging_path"] is not None:
        need("staging_after" in access)
    if points or product is not None or report["path_control"] is not None:
        need(profile is not None and report["delete_child_control"] == "PASS")
    if complete:
        need(profile is not None and report["reason"] is None and report["win32"] is None
             and report["delete_child_control"] == "PASS" and report["staging"] == "before_first_write"
             and report["helper_calls"] == 1 and not errors)
    else:
        need(report["reason"] in STAGES and (report["win32"] is None or uint(report["win32"])))


def prepare_report(report, measurement):
    if measurement is not None:
        report.update(points=measurement.points, access=measurement.access, path_control=measurement.control,
                      staging_path=measurement.path_probe, staging=measurement.staging, product=measurement.product,
                      helper_calls=measurement.helper_calls, observation_errors=measurement.errors)
    points = report["points"]
    report["comparison"] = {name: comparison(points["original"], points[name]) for name in POINTS[1:]
                            if "original" in points and name in points}
    before = report["comparison"].get("staging_before")
    product = report["product"]
    if before is not None and product is not None and product["outcome"] in ("returned", "descriptor_mismatch"):
        report["transfer"] = "skipped_equal" if before["same_bytes"] else "applied"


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
        try:
            report = json.loads(args.validate_report.read_text(encoding="utf-8-sig"),
                                object_pairs_hook=base["unique_json_keys"])
            validate(report, args.commit, args.tree, args.worker_exit)
        except Exception:
            print('{"status":"MEASUREMENT_BLOCKED","reason":"unverified_report"}')
            return 2
        print(json.dumps(report))
        return args.worker_exit
    stage = "preflight"
    report = dict(commit=args.commit, tree=None, profile=None, case="sequential/inherited", delete_child_control=None,
                  staging="unconfirmed", helper_calls=0, observation_errors={}, points={}, access={},
                  path_control=None, staging_path=None, comparison={}, transfer=None, product=None)
    measurement = None
    try:
        report["tree"] = base["preflight"](args.source.resolve(), args.scratch.resolve(), args.commit)
        report["profile"] = PROFILE
        sys.path.insert(0, str(args.source.resolve()))
        from pii_shield import mask_document, pipeline, unmask_document

        sid = base["worker_sid"]()
        native = base["Native"]()
        with tempfile.TemporaryDirectory(prefix="q01b-ntfs-", dir=args.scratch) as work, native.probe() as token:
            stage = "delete_child_control"
            root = Path(work)
            base["check_delete_child_control"](root, native, token, sid)
            report["delete_child_control"] = "PASS"
            scenario = root / "sequential-inherited"
            scenario.mkdir()
            stage = "scenario"
            measurement = Measurement(native, token, sid)
            helper = pipeline._copy_windows_restore_access
            with patch.object(pipeline, "_copy_windows_restore_access",
                              lambda *args: observe_helper(measurement, helper, *args)):
                base["exercise"](scenario, native, token, unmask_document, mask_document, sid,
                                 "sequential", "inherited", measurement)
        stage = "completeness"
        prepare_report(report, measurement)
        report.update(status="MEASUREMENT_COMPLETE", reason=None, win32=None)
        validate(report, args.commit, report["tree"], 0)
    except Exception as exc:
        prepare_report(report, measurement)
        report.update(status="MEASUREMENT_BLOCKED", reason=stage, win32=win32_code(exc))
        print(json.dumps(report))
        return 2
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
