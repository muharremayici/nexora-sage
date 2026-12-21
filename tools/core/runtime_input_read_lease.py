"""Invocation-owned Windows read handles for sharing captured runtime bytes.

FILE_SHARE_READ denies data writes and replacement through every hard-link name
while the handle is held. Directory handles deny renames; membership is still
scanned freshly by the image owner. No service, persistent lock or cache result
is created. Other platforms use ordinary fresh byte reads instead of pretending
that advisory locks provide the same guarantee.
"""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import stat
import threading

from tools.core.unmanaged_atomic_io import native_filesystem_path

# Observe native bytes without invoking a test's patched filesystem API.
_RAW_FILE = io.FileIO
_LSTAT = os.lstat
_FSTAT = os.fstat


def _io(path):
    return Path(native_filesystem_path(path))


def _regular(info):
    return stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400


def _facts(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns


def _same_opened_file(path_info, handle_info):
    # Windows fabricates executable permission bits from a pathname suffix;
    # fstat has no pathname and reports different permission bits for .exe.
    # File kind, identity, size and mtime must still agree across both lanes.
    if os.name == "nt":
        facts = lambda s: (s.st_dev, s.st_ino, stat.S_IFMT(s.st_mode), s.st_size, s.st_mtime_ns)
        return facts(path_info) == facts(handle_info)
    return _facts(path_info) == _facts(handle_info)


def capture_file_fact(path, limit):
    path = _io(path)
    before = _LSTAT(path)
    if not _regular(before) or before.st_size > limit:
        raise ValueError("runtime_input_not_regular_or_file_budget")
    h, count = hashlib.sha256(), 0
    with _RAW_FILE(path, "rb") as stream:
        opened = _FSTAT(stream.fileno())
        if not _same_opened_file(before, opened):
            raise ValueError("runtime_input_changed_before_read")
        while chunk := stream.read(min(1024 * 1024, limit + 1 - count)):
            count += len(chunk)
            if count > limit:
                raise ValueError("runtime_input_file_budget")
            h.update(chunk)
        if count != before.st_size or _facts(_FSTAT(stream.fileno())) != _facts(opened):
            raise ValueError("runtime_input_changed_during_read")
    if _facts(_LSTAT(path)) != _facts(before):
        raise ValueError("runtime_input_changed_after_read")
    return {"sha256": h.hexdigest(), "bytes": count, "mode": stat.S_IMODE(before.st_mode),
            "read_only": bool(getattr(before, "st_file_attributes", 0) & 1)}


class RuntimeInputReadLease:
    def __init__(self, maximum_handles=131072):
        self.maximum_handles = maximum_handles
        self._binding = (os.getpid(), threading.get_ident())
        self._files = {}
        self._directories = {}
        self._closed = False
        self._kernel = None
        self.byte_reads = 0
        self.shared_file_observations = 0

    def _check(self):
        if self._closed or self._binding != (os.getpid(), threading.get_ident()):
            raise ValueError("runtime_read_lease_outside_owned_invocation")

    def __enter__(self):
        self._check()
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        if self._closed:
            return
        self._check()
        errors = []
        for handle, *_ in self._files.values():
            if not self._api().CloseHandle(handle): errors.append("file_handle_close_failed")
        for handle in self._directories.values():
            if not self._api().CloseHandle(handle): errors.append("directory_handle_close_failed")
        self._files.clear()
        self._directories.clear()
        self._closed = True
        if errors:
            raise OSError("runtime_read_lease_cleanup_incomplete:" + ",".join(sorted(set(errors))))

    def _api(self):
        if self._kernel is None:
            import ctypes
            from ctypes import wintypes
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                          wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
            kernel.CreateFileW.restype = wintypes.HANDLE
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle.restype = wintypes.BOOL
            kernel.GetCurrentProcess.restype = wintypes.HANDLE
            kernel.DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                                               ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel.DuplicateHandle.restype = wintypes.BOOL
            self._kernel = kernel
        return self._kernel

    def _open(self, path, *, directory=False):
        import ctypes
        kernel = self._api()
        flags = 0x00200000 | (0x02000000 if directory else 0)  # OPEN_REPARSE_POINT, BACKUP_SEMANTICS
        handle = kernel.CreateFileW(native_filesystem_path(path), 0x80 if directory else 0x80000000,
                                    3 if directory else 1, None, 3, flags, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        return handle

    def _duplicate_fd(self, handle):
        import ctypes
        import msvcrt
        from ctypes import wintypes
        kernel = self._api()
        process = kernel.GetCurrentProcess()
        duplicate = wintypes.HANDLE()
        if not kernel.DuplicateHandle(process, handle, process, ctypes.byref(duplicate), 0, False, 2):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(duplicate.value, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            kernel.CloseHandle(duplicate.value)
            raise
        try:
            os.set_inheritable(fd, False)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _handle_stat(self, handle):
        fd = self._duplicate_fd(handle)
        try:
            return _FSTAT(fd)
        finally:
            os.close(fd)

    def _parents(self, path):
        for parent in reversed(path.parents):
            if parent == Path(parent.anchor) or parent in self._directories:
                continue
            if len(self._files) + len(self._directories) >= self.maximum_handles:
                raise ValueError("runtime_read_lease_handle_budget")
            info = _LSTAT(native_filesystem_path(parent))
            if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("runtime_read_lease_linked_parent")
            handle = self._open(parent, directory=True)
            fd = None
            retained = False
            try:
                fd = self._duplicate_fd(handle)
                opened = _FSTAT(fd)
                after = _LSTAT(native_filesystem_path(parent))
                identity = lambda s: (s.st_dev, s.st_ino, stat.S_IFMT(s.st_mode))
                if (identity(info) != identity(opened) or identity(info) != identity(after)
                        or getattr(after, "st_file_attributes", 0) & 0x400):
                    raise ValueError("runtime_read_lease_parent_replaced")
                self._directories[parent] = handle
                retained = True
            finally:
                if fd is not None:
                    os.close(fd)
                if not retained:
                    self._api().CloseHandle(handle)

    def file_fact(self, path, limit):
        self._check()
        if os.name != "nt":
            self.byte_reads += 1
            return capture_file_fact(path, limit)
        # Do not resolve away reparse parents before checking and locking them.
        path = Path(os.path.abspath(path))
        self._parents(path)
        before = _LSTAT(native_filesystem_path(path))
        if not _regular(before) or before.st_size > limit:
            raise ValueError("runtime_read_lease_input_invalid")
        if path in self._files:
            handle, original, fact = self._files[path]
            current = self._handle_stat(handle)
            if not _same_opened_file(before, current) or current.st_size != original.st_size:
                raise ValueError("runtime_read_lease_input_replaced")
            self.shared_file_observations += 1
            return {**fact, "mode": stat.S_IMODE(before.st_mode),
                    "read_only": bool(getattr(before, "st_file_attributes", 0) & 1)}
        if len(self._files) + len(self._directories) >= self.maximum_handles:
            raise ValueError("runtime_read_lease_handle_budget")
        handle = self._open(path)
        fd = None
        retained = False
        try:
            fd = self._duplicate_fd(handle)
            opened = _FSTAT(fd)
            if not _same_opened_file(before, opened):
                raise ValueError("runtime_read_lease_input_replaced_before_read")
            count, sha = 0, hashlib.sha256()
            while chunk := os.read(fd, min(1024 * 1024, limit + 1 - count)):
                count += len(chunk)
                if count > limit:
                    raise ValueError("runtime_read_lease_file_budget")
                sha.update(chunk)
            if count != before.st_size or _facts(_FSTAT(fd)) != _facts(opened):
                raise ValueError("runtime_read_lease_input_changed_during_read")
            if _facts(_LSTAT(native_filesystem_path(path))) != _facts(before):
                raise ValueError("runtime_read_lease_path_changed_during_read")
            fact = {"sha256": sha.hexdigest(), "bytes": count, "mode": stat.S_IMODE(before.st_mode),
                    "read_only": bool(getattr(before, "st_file_attributes", 0) & 1)}
            self._files[path] = (handle, opened, fact)
            retained = True  # Only the native HANDLE remains held across calls.
            self.byte_reads += 1
            return dict(fact)
        finally:
            if fd is not None:
                os.close(fd)
            if not retained:
                self._api().CloseHandle(handle)

    def file_digest(self, path):
        return self.file_fact(path, 512 * 1024 * 1024)["sha256"]
