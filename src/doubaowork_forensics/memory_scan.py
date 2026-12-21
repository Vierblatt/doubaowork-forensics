"""Discover SQLCipher keys in the memory of a running process (Windows only).

The DoubaoWork desktop client keeps the plain SQL text of the key pragma around, e.g.

    PRAGMA key = 'x"BFE4...70F"'

so a simple byte search over readable committed regions is enough.
"""
from __future__ import annotations

import re
import sys
from typing import Iterable, Iterator, List, Optional, Sequence

PRAGMA_KEY_RE = re.compile(rb"PRAGMA\s+key\s*=\s*['\"]?x['\"]([0-9A-Fa-f]{64})['\"]?", re.IGNORECASE)

if sys.platform == "win32":  # pragma: no cover - platform specific
    import ctypes
    import ctypes.wintypes as wt

    _k32 = ctypes.windll.kernel32
    _PROCESS_VM_READ = 0x0010
    _PROCESS_QUERY_INFORMATION = 0x0400
    _MEM_COMMIT = 0x1000
    _READABLE = frozenset((0x02, 0x04, 0x06, 0x20, 0x40, 0x80))
    _MAX_USER_ADDR = 0x7FFFFFFF0000

    class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wt.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
        ]


def iter_readable_regions(pid: int, max_total: int = 2_000_000_000) -> Iterator[bytes]:
    """Yield committed readable memory regions of a Windows process."""
    if sys.platform != "win32":
        raise NotImplementedError("memory scanning is implemented for Windows only")
    handle = _k32.OpenProcess(_PROCESS_VM_READ | _PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        raise OSError("OpenProcess failed for pid %d (error %d)" % (pid, _k32.GetLastError()))
    total = 0
    try:
        addr = 0
        mbi = _MEMORY_BASIC_INFORMATION()
        while addr < _MAX_USER_ADDR and total < max_total:
            if not _k32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                break
            size = mbi.RegionSize or 0x1000
            if mbi.State == _MEM_COMMIT and (mbi.Protect & 0xFF) in _READABLE:
                buf = ctypes.create_string_buffer(size)
                got = ctypes.c_size_t(0)
                if _k32.ReadProcessMemory(handle, ctypes.c_void_p(mbi.BaseAddress), buf, size, ctypes.byref(got)) and got.value:
                    data = buf.raw[:got.value]
                    total += len(data)
                    yield data
            addr = (mbi.BaseAddress or addr) + size
            if size == 0:
                break
    finally:
        _k32.CloseHandle(handle)


def extract_pragma_keys(data: bytes) -> List[str]:
    """Return hex key strings found in PRAGMA key statements inside a memory buffer."""
    return [m.group(1).decode("ascii").upper() for m in PRAGMA_KEY_RE.finditer(data)]


def scan_process_for_keys(pid: int) -> List[str]:
    """Scan a process and return unique SQLCipher hex key strings in discovery order."""
    seen = set()
    out: List[str] = []
    for region in iter_readable_regions(pid):
        for key in extract_pragma_keys(region):
            if key not in seen:
                seen.add(key)
                out.append(key)
    return out


def passphrase_literal(hex_key: str) -> str:
    """Build the passphrase string that the client actually feeds to SQLCipher.

    The PRAGMA text is: PRAGMA key = 'x"HEX"'
    SQLite strips the outer single quotes, leaving the 66-character literal x"HEX".
    """
    return 'x"' + hex_key.upper() + '"'
