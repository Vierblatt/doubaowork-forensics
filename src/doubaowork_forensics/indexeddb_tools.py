"""Thin wrapper around Google's dfindexeddb CLI for dumping Chromium IndexedDB leveldb directories."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys


def dump_indexeddb(leveldb_dir: str, output_jsonl: str, flavor: str = "chrome") -> str:
    """Dump an IndexedDB leveldb directory to JSONL and return the output path.

    Requires the third-party 'dfindexeddb' package (pip install dfindexeddb).
    """
    if not os.path.isdir(leveldb_dir):
        raise FileNotFoundError(leveldb_dir)
    exe = shutil.which("dfindexeddb")
    base = [exe] if exe else [sys.executable, "-m", "dfindexeddb"]
    os.makedirs(os.path.dirname(os.path.abspath(output_jsonl)), exist_ok=True)
    cmd = base + ["db", "-s", leveldb_dir, "-f", flavor, "-o", "jsonl"]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if proc.returncode != 0 and not proc.stdout:
        raise RuntimeError("dfindexeddb failed: " + proc.stderr.decode("utf-8", "replace")[:500])
    with open(output_jsonl, "wb") as f:
        f.write(proc.stdout)
    return output_jsonl
