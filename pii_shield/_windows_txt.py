"""Сохранение восстановленного TXT под новым именем на Windows."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import stat
from uuid import uuid4


_EXISTS = "Перезапись TXT в Windows запрещена. Выберите новое имя в закрытом каталоге."
_PRIVATE = "Выберите закрытый локальный каталог NTFS, принадлежащий вашему пользователю."
_SYSTEM = "S-1-5-18"
_ADMINS = "S-1-5-32-544"
_INVALID_HANDLE = C.c_void_p(-1).value


class _SecurityAttributes(C.Structure):
    _fields_ = [("length", W.DWORD), ("descriptor", C.c_void_p), ("inherit_handle", W.BOOL)]


def _bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


def _check(ok):
    if not ok:
        raise C.WinError(C.get_last_error())


def _check_status(error):
    if error:
        raise C.WinError(error)


def _require_absent(target):
    try:
        target.lstat()
    except FileNotFoundError:
        return
    raise ValueError(_EXISTS)


class _WindowsFiles:
    def __init__(self):
        kernel = C.WinDLL("kernel32", use_last_error=True)
        security = C.WinDLL("advapi32", use_last_error=True)
        ptr, dword_ptr = C.c_void_p, C.POINTER(W.DWORD)
        pointer = C.POINTER(ptr)
        self.create = _bind(kernel, "CreateFileW", W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD,
                            C.POINTER(_SecurityAttributes), W.DWORD, W.DWORD, W.HANDLE)
        self.close_handle = _bind(kernel, "CloseHandle", W.BOOL, W.HANDLE)
        self.local_free = _bind(kernel, "LocalFree", W.HANDLE, W.HANDLE)
        self.get_process = _bind(kernel, "GetCurrentProcess", W.HANDLE)
        self.drive_type = _bind(kernel, "GetDriveTypeW", W.UINT, W.LPCWSTR)
        self.volume_info = _bind(kernel, "GetVolumeInformationByHandleW", W.BOOL,
                                 W.HANDLE, W.LPWSTR, W.DWORD, dword_ptr, dword_ptr, dword_ptr, W.LPWSTR, W.DWORD)
        self.file_info = _bind(kernel, "GetFileInformationByHandleEx", W.BOOL,
                               W.HANDLE, C.c_int, ptr, W.DWORD)
        self.open_token = _bind(security, "OpenProcessToken", W.BOOL,
                                W.HANDLE, W.DWORD, C.POINTER(W.HANDLE))
        self.token_info = _bind(security, "GetTokenInformation", W.BOOL,
                                W.HANDLE, C.c_int, ptr, W.DWORD, dword_ptr)
        self.sid_string = _bind(security, "ConvertSidToStringSidW", W.BOOL, ptr, pointer)
        self.parse_sddl = _bind(security, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                                W.BOOL, W.LPCWSTR, W.DWORD, pointer, dword_ptr)
        self.get_security = _bind(security, "GetSecurityInfo", W.DWORD,
                                  W.HANDLE, C.c_int, W.DWORD, pointer, pointer, pointer, pointer, pointer)
        self.control = _bind(security, "GetSecurityDescriptorControl", W.BOOL,
                             ptr, C.POINTER(W.WORD), dword_ptr)
        self.acl_info = _bind(security, "GetAclInformation", W.BOOL,
                              ptr, ptr, W.DWORD, C.c_int)
        self.ace = _bind(security, "GetAce", W.BOOL, ptr, W.DWORD, pointer)

    def sid_text(self, sid):
        value = C.c_void_p()
        _check(self.sid_string(sid, C.byref(value)))
        try:
            return C.wstring_at(value)
        finally:
            self.local_free(value)

    def current_sid(self):
        token = W.HANDLE()
        _check(self.open_token(self.get_process(), 0x0008, C.byref(token)))  # TOKEN_QUERY.
        try:
            size = W.DWORD()
            self.token_info(token, 1, None, 0, C.byref(size))  # TokenUser.
            _check(size.value > 0)
            data = C.create_string_buffer(size.value)
            _check(self.token_info(token, 1, data, len(data), C.byref(size)))
            # TOKEN_USER начинается с SID_AND_ATTRIBUTES, первое поле — указатель SID.
            return self.sid_text(C.c_void_p.from_buffer(data))
        finally:
            _check(self.close_handle(token))

    def attributes(self, handle):
        info = (W.DWORD * 2)()
        _check(self.file_info(handle, 9, info, C.sizeof(info)))  # FileAttributeTagInfo.
        return info[0]

    def check_private(self, handle, sid, *, staged_file=False):
        owner, dacl, descriptor = (C.c_void_p() for _ in range(3))
        _check_status(self.get_security(handle, 1, 0x05, C.byref(owner), None,
                                        C.byref(dacl), None, C.byref(descriptor)))
        try:
            if not dacl.value or not owner.value or self.sid_text(owner) != sid:
                raise ValueError(_PRIVATE)
            flags, revision = W.WORD(), W.DWORD()
            _check(self.control(descriptor, C.byref(flags), C.byref(revision)))
            if staged_file and not flags.value & 0x1000:  # SE_DACL_PROTECTED.
                raise ValueError("Закрытая DACL временного TXT не подтверждена.")
            size_info = (W.DWORD * 3)()
            _check(self.acl_info(dacl, size_info, C.sizeof(size_info), 2))  # AclSizeInformation.
            allowed = {sid, _SYSTEM} if staged_file else {sid, _SYSTEM, _ADMINS}
            user_access = False
            for index in range(size_info[0]):
                item = C.c_void_p()
                _check(self.ace(dacl, index, C.byref(item)))
                ace_type = C.c_ubyte.from_address(item.value).value
                if ace_type == 1 and not staged_file:  # ACCESS_DENIED_ACE.
                    continue
                # ACCESS_ALLOWED_ACE: SID начинается после заголовка и маски.
                if ace_type != 0:
                    raise ValueError(_PRIVATE)
                trustee = self.sid_text(item.value + 8)
                if trustee not in allowed:
                    raise ValueError(_PRIVATE)
                if staged_file and trustee == sid:
                    mask = W.DWORD.from_address(item.value + 4).value
                    user_access |= mask & 0x1F01FF == 0x1F01FF
            if staged_file and not user_access:
                raise ValueError("Доступ владельца к новому TXT не подтверждён.")
        finally:
            self.local_free(descriptor)

    @contextmanager
    def directory(self, path, sid):
        if self.drive_type(path.anchor) not in (2, 3):  # Съёмный либо локальный диск.
            raise ValueError(_PRIVATE)
        # READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS |
        # FILE_FLAG_OPEN_REPARSE_POINT. Удерживаем каталог без FILE_SHARE_DELETE.
        handle = self.create(str(path), 0x00020080, 3, None, 3, 0x02200000, None)
        _check(handle != _INVALID_HANDLE)
        try:
            attrs = self.attributes(handle)
            filesystem = C.create_unicode_buffer(32)
            _check(self.volume_info(handle, None, 0, None, None, None, filesystem, len(filesystem)))
            if (filesystem.value != "NTFS" or not attrs & stat.FILE_ATTRIBUTE_DIRECTORY
                    or attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError(_PRIVATE)
            self.check_private(handle, sid)
            yield handle
        finally:
            _check(self.close_handle(handle))

    def create_stage(self, path, sid):
        descriptor = C.c_void_p()
        # D:P отключает наследование ещё при CREATE_NEW. Права получает владелец и SYSTEM.
        sddl = f"O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)"
        _check(self.parse_sddl(sddl, 1, C.byref(descriptor), None))
        try:
            attributes = _SecurityAttributes(C.sizeof(_SecurityAttributes), descriptor.value, False)
            handle = self.create(str(path), 0xC0000000, 0, C.byref(attributes), 1, 0x80, None)
            _check(handle != _INVALID_HANDLE)
            return handle
        finally:
            self.local_free(descriptor)

    @contextmanager
    def stream(self, handle):
        import msvcrt

        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        except BaseException:
            _check(self.close_handle(handle))
            raise
        try:
            with open(fd, "r+b", buffering=0, closefd=False) as stream:
                yield stream
        finally:
            os.close(fd)


def _save_new_txt(api, target, payload, check_target):
    sid = api.current_sid()
    with api.directory(target.parent, sid) as directory:
        check_target()
        _require_absent(target)
        staged = target.parent / f".txt_restore_{uuid4().hex}.tmp"
        handle = api.create_stage(staged, sid)
        try:
            try:
                api.check_private(handle, sid, staged_file=True)
                encryption = api.attributes(directory) & stat.FILE_ATTRIBUTE_ENCRYPTED
                if (api.attributes(handle) & stat.FILE_ATTRIBUTE_ENCRYPTED) != encryption:
                    raise ValueError("Не удалось сохранить атрибут шифрования каталога.")
            except BaseException:
                _check(api.close_handle(handle))
                raise
            with api.stream(handle) as stream:
                if stream.write(payload) != len(payload):
                    raise OSError("Временная запись TXT неполна")
                stream.flush()
                stream.seek(0)
                if stream.read() != payload:
                    raise ValueError("Временный результат восстановления TXT неполный.")
                api.check_private(handle, sid, staged_file=True)
                if (api.attributes(handle) & stat.FILE_ATTRIBUTE_ENCRYPTED) != encryption:
                    raise ValueError("Изменился атрибут шифрования временного TXT.")
            api.check_private(directory, sid)
            check_target()
            # На Windows os.rename не заменяет занятое имя, в том числе при коллизии.
            try:
                os.rename(staged, target)
            except FileExistsError as exc:
                raise ValueError(_EXISTS) from exc
        except BaseException:
            staged.unlink(missing_ok=True)
            raise


def save_new_txt(target: Path, text: str, check_target):
    target = target.absolute()
    if not target.name or ":" in target.name or target.is_reserved() or target.name.rstrip(" .") != target.name:
        raise ValueError("Выберите обычное новое имя файла TXT.")
    try:
        _require_absent(target)
        _save_new_txt(_WindowsFiles(), target, text.encode("utf-8"), check_target)
    except OSError as exc:
        raise ValueError(f"Не удалось сохранить новый TXT в Windows: {exc.strerror or exc}") from exc
