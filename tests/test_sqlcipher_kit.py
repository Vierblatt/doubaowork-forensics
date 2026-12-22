import os
from Crypto.Cipher import AES
from doubaowork_forensics import sqlcipher_kit as sk


def make_page(enc_bytes: bytes, iv: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).encrypt(enc_bytes)


def encrypt_body(pt: bytes, iv: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pt)


def test_derive_key_deterministic():
    k1 = sk.derive_key('x"AB"', b"0123456789abcdef", 4000, "sha512", 32)
    k2 = sk.derive_key(b'x"AB"', b"0123456789abcdef", 4000, "sha512", 32)
    assert len(k1) == 32 and k1 == k2


def test_valid_btree_page():
    # leaf page type 13, ncell 6, content start 0x0ecf
    dec = bytes.fromhex("0d000000060ecf00") + bytes(sk.CIPHER_LEN - 8)
    assert sk.valid_btree_page(dec)
    assert not sk.valid_btree_page(bytes(sk.CIPHER_LEN))


def test_page_and_wal_roundtrip():
    salt = bytes(range(16))
    passphrase = 'x"' + "AB" * 32 + '"'
    key = sk.derive_key(passphrase, salt)
    ps = sk.PAGE_SIZE
    iv = bytes(range(16, 32))
    plain_pages = {}
    for pg in range(1, 4):
        if pg == 1:
            body = bytearray(bytes(sk.CIPHER_LEN - 16))
            body[0:2] = bytes.fromhex("1000")
            plain_pages[pg] = sk.SQLITE_MAGIC + bytes(body) + bytes(16)
        else:
            leaf = bytes.fromhex("0d000000060ecf00") + bytes(sk.CIPHER_LEN - 8)
            plain_pages[pg] = leaf + bytes(16)
    # encrypt
    enc = {}
    for pg, plain in plain_pages.items():
        if pg == 1:
            stored = salt + encrypt_body(plain[16:4080], iv, key) + iv
            assert len(stored) == ps
        else:
            stored = encrypt_body(plain[:4080], iv, key) + iv
        enc[pg] = stored
    db = b"".join(enc[p] for p in (1, 2, 3))
    score, k = sk.score_passphrase('x"' + "AB" * 32 + '"', db)
    assert k == key and score == 2
    out, pv, k2 = sk.decrypt_database_bytes(db, ['x"' + "AB" * 32 + '"'], min_score=2)
    assert pv == 'x"' + "AB" * 32 + '"' and k2 == key
    for pg in (2, 3):
        assert out[(pg - 1) * ps + 0] == 13
    assert out[:16] == sk.SQLITE_MAGIC
    # WAL: frame header 24 bytes + encrypted page, committed
    import struct
    frame1 = struct.pack(">IIIIII", 2, 3, 0, 0, 0, 0) + enc[2]
    wal = bytes(32) + frame1
    pages = sk.decrypt_wal_bytes(wal, salt, key)
    assert 2 in pages and pages[2] == plain_pages[2][:4080]
    merged = sk.merge_wal_into_image(out, pages)
    assert len(merged) == 3 * ps
