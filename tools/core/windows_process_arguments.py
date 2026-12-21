"""Native Windows command-line decoding for observations; never launch a process."""
from __future__ import annotations
import os


def command_line_parser():
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes
    shell = ctypes.WinDLL("shell32",use_last_error=True)
    kernel = ctypes.WinDLL("kernel32",use_last_error=True)
    shell.CommandLineToArgvW.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(ctypes.c_int)]
    shell.CommandLineToArgvW.restype=ctypes.POINTER(wintypes.LPWSTR)
    kernel.LocalFree.argtypes=[wintypes.HLOCAL]
    kernel.LocalFree.restype=wintypes.HLOCAL
    def parse(command):
        if not isinstance(command,str) or not command or chr(0) in command:
            raise ValueError("windows_command_line_invalid")
        count=ctypes.c_int()
        pointer=shell.CommandLineToArgvW(command,ctypes.byref(count))
        if not pointer:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not 1<=count.value<=4096:
                raise ValueError("windows_argument_count_budget")
            return [pointer[i] for i in range(count.value)]
        finally:
            kernel.LocalFree(pointer)
    return parse
