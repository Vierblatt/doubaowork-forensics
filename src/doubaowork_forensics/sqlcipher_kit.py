"""SQLCipher fork helpers used by DoubaoWork (Rust aha_db SDK, statically linked in liblark.dll).

Layout recovered empirically (see docs/sqlcipher-notes.md):

* page size 4096, header reserved-space byte stays 32 (autovacuum pointer-map pages depend on it)
* pages >= 2: ciphertext = page[0:4080], per-page IV = page[4080:4096] (last 16 bytes)
* page 1: [0:16] plaintext salt, ciphertext = page[16:4080], per-page IV = page[4080:4096]
* AES-256-CBC; key = PBKDF2-HMAC-SHA512(passphrase, salt, 4000, dklen=32)
* WAL frame = 24-byte header + 4096-byte encrypted page; same layout; only frames up to last commit apply
"""
from __future__ import annotations

import hashlib
import os
import struct
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from Crypto.Cipher import AES

PAGE_SIZE = 4096
CIPHER_LEN = PAGE_SIZE - 16
IV_LEN = 16
BTREE_TYPES = frozenset((2, 5, 10, 13))
SQLITE_MAGIC = b"SQLite format 3\x00"
DEFAULT_ITERATIONS = 4000
DEFAULT_HASH = "sha512"


def derive_key(passphrase: str | bytes, salt: bytes, iterations: int = DEFAULT_ITERATIONS,
               hash_name: str = DEFAULT_HASH, dklen: int = 32) -> bytes:
    """Derive an AES-256 key from the SQLCipher passphrase and the 16-byte page-1 salt."""
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")
    return hashlib.pbkdf2_hmac(hash_name, passphrase, salt, iterations, dklen)


def valid_btree_page(dec: bytes) -> bool:
    """Heuristic validation of a decrypted 4080-byte page body."""
    if len(dec) < 8:
        return False
    t = dec[0]
    if t not in BTREE_TYPES:
        return False
    ncell = struct.unpack_from(">H", dec, 3)[0]
    if ncell >= 2000:
        return False
    content = struct.unpack_from(">H", dec, 5)[0] if t in (2, 10, 13) else struct.unpack_from(">H", dec, 8)[0]
    return 8 < content < CIPHER_LEN


def decrypt_page(enc_page: bytes, key: bytes, page_no: int) -> Optional[bytes]:
    """Decrypt one stored 4096-byte page and rebuild a SQLite-addressable page.

    Bytes past the usable region (reserved 32) are zero-filled: the stored IV is not needed
    by SQLite once the btree body is decrypted.
    """
    if len(enc_page) != PAGE_SIZE:
        return None
    iv = enc_page[4080:4096]
    if page_no == 1:
        try:
            body = AES.new(key, AES.MODE_CBC, iv).decrypt(enc_page[16:4080])
        except ValueError:
            return None
        if len(body) != 4064:
            return None
        return SQLITE_MAGIC + body + bytes(16)
    try:
        dec = AES.new(key, AES.MODE_CBC, iv).decrypt(enc_page[0:4080])
    except ValueError:
        return None
    return dec + bytes(16)


def score_passphrase(passphrase: str | bytes, db_bytes: bytes, sample_pages: int = 12) -> Tuple[int, bytes]:
    """Return (score, derived_key) by counting plausible btree pages among the first pages (>=2)."""
    salt = db_bytes[:16]
    key = derive_key(passphrase, salt)
    npages = len(db_bytes) // PAGE_SIZE
    score = 0
    for pg in range(2, min(sample_pages, npages) + 1):
        enc = db_bytes[(pg - 1) * PAGE_SIZE: pg * PAGE_SIZE]
        try:
            dec = AES.new(key, AES.MODE_CBC, enc[4080:4096]).decrypt(enc[:4080])
        except ValueError:
            continue
        if valid_btree_page(dec):
            score += 1
    return score, key


def decrypt_database_bytes(db_bytes: bytes, passphrases: Sequence[str] | str,
                           min_score: int = 3) -> Tuple[bytes, str, bytes]:
    """Decrypt a whole database image. Returns (plaintext_image, chosen_passphrase, key)."""
    if isinstance(passphrases, str):
        passphrases = [passphrases]
    npages = len(db_bytes) // PAGE_SIZE
    if npages < 3:
        raise ValueError("database too small or not a 4096-byte page image")
    best = None
    for pv in passphrases:
        score, key = score_passphrase(pv, db_bytes)
        if best is None or score > best[0]:
            best = (score, pv, key)
    score, pv, key = best  # type: ignore[misc]
    if score < min_score:
        raise ValueError("no passphrase produced a plausible btree page layout (best score %d)" % score)
    out = bytearray()
    for pg in range(1, npages + 1):
        enc = db_bytes[(pg - 1) * PAGE_SIZE: pg * PAGE_SIZE]
        page = decrypt_page(enc, key, pg)
        if page is None:
            page = bytes(PAGE_SIZE)
        out += page
    return bytes(out), pv, key


def decrypt_database_file(input_path: str, output_path: str, passphrases: Sequence[str] | str) -> Tuple[int, str]:
    """Decrypt a DB file on disk. Returns (score, passphrase_used)."""
    data = open(input_path, "rb").read()
    plain, pv, _key = decrypt_database_bytes(data, passphrases)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    open(output_path, "wb").write(plain)
    # recompute score for reporting
    score, _ = score_passphrase(pv, data)
    return score, pv


def decrypt_wal_bytes(wal_bytes: bytes, db_salt: bytes, key: bytes) -> Dict[int, bytes]:
    """Decrypt committed WAL frames. Returns {pgno: plaintext_page_body} for valid btree frames.

    Page 1 frames are skipped (main database page 1 is used instead).
    """
    if len(wal_bytes) < 32 + 24 + PAGE_SIZE:
        return {}
    fs = 24 + PAGE_SIZE
    nframes = (len(wal_bytes) - 32) // fs
    last_commit = -1
    for fi in range(nframes):
        if struct.unpack_from(">I", wal_bytes, 32 + fi * fs + 4)[0] != 0:
            last_commit = fi
    pages: Dict[int, bytes] = {}
    for fi in range(min(last_commit + 1, nframes)):
        off = 32 + fi * fs
        pgno = struct.unpack_from(">I", wal_bytes, off)[0]
        enc = wal_bytes[off + 24: off + 24 + PAGE_SIZE]
        try:
            dec = AES.new(key, AES.MODE_CBC, enc[4080:4096]).decrypt(enc[0:4080])
        except ValueError:
            continue
        if pgno != 1 and valid_btree_page(dec):
            pages[pgno] = dec
    return pages


def merge_wal_into_image(db_plain: bytes, wal_pages: Dict[int, bytes]) -> bytes:
    """Overlay decrypted WAL page bodies onto a decrypted main image."""
    if not wal_pages:
        return db_plain
    npages = max(len(db_plain) // PAGE_SIZE, max(wal_pages))
    out = bytearray()
    for pg in range(1, npages + 1):
        if pg in wal_pages:
            out += wal_pages[pg] + bytes(16)
        else:
            out += db_plain[(pg - 1) * PAGE_SIZE: pg * PAGE_SIZE].ljust(PAGE_SIZE, b"\x00")
    return bytes(out)
