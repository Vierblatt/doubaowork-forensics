"""Command line entry point: dwb-forensics <command> ..."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import sqlcipher_kit as sk
from . import transcript as tr


def _passphrases(args) -> list[str]:
    vals = []
    for p in (args.passphrase or []):
        vals.append(p)
    for hx in (args.hex_key or []):
        vals.append('x"' + hx.upper().strip('"') + '"')
    if getattr(args, "scan_pid", None):
        try:
            from .memory_scan import scan_process_for_keys, passphrase_literal
        except Exception as e:
            raise SystemExit("memory scan unavailable: %s" % e)
        for hx in scan_process_for_keys(args.scan_pid):
            vals.append(passphrase_literal(hx))
    if not vals:
        raise SystemExit("need --passphrase, --hex-key or --scan-pid")
    return vals


def cmd_decrypt(args) -> int:
    data = open(args.input, "rb").read()
    pass_list = _passphrases(args)
    try:
        plain, pv, key = sk.decrypt_database_bytes(data, pass_list)
    except ValueError as e:
        print("decrypt failed:", e, file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    if args.wal:
        walp = args.input + "-wal"
        if os.path.exists(walp):
            salt = data[:16]
            pages = sk.decrypt_wal_bytes(open(walp, "rb").read(), salt, key)
            plain = sk.merge_wal_into_image(plain, pages)
            print("applied %d WAL pages" % len(pages), file=sys.stderr)
    open(args.output, "wb").write(plain)
    print("decrypted %s -> %s (pages=%d)" % (args.input, args.output, len(plain) // sk.PAGE_SIZE))
    return 0


def cmd_transcript(args) -> int:
    recs = []
    for path in args.inputs:
        recs.extend(tr.load_jsonl(path))
    sessions = tr.collect_sessions(recs)
    text = tr.render_transcript(sessions)
    open(args.output, "w", encoding="utf-8").write(text)
    print("sessions=%d chars=%d -> %s" % (len(sessions), len(text), args.output))
    return 0


def cmd_conversations(args) -> int:
    recs = []
    for path in args.inputs:
        recs.extend(tr.load_jsonl(path))
    convs = tr.conversations_from_records(recs)
    text = json.dumps(convs, ensure_ascii=False, indent=2)
    if args.output:
        open(args.output, "w", encoding="utf-8").write(text)
        print("conversations=%d -> %s" % (len(convs), args.output))
    else:
        print(text)
    return 0


def cmd_dump(args) -> int:
    from .indexeddb_tools import dump_indexeddb
    out = dump_indexeddb(args.path, args.output, args.flavor)
    print("dumped ->", out)
    return 0


def cmd_scan_keys(args) -> int:
    from .memory_scan import scan_process_for_keys, passphrase_literal
    for hx in scan_process_for_keys(args.pid):
        print("PRAGMA key = " + repr(passphrase_literal(hx)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dwb-forensics", description="DoubaoWork local forensics toolkit (read-only)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("dump-indexeddb", help="dump an IndexedDB leveldb directory to JSONL via dfindexeddb")
    d.add_argument("path")
    d.add_argument("-o", "--output", required=True)
    d.add_argument("--flavor", default="chrome")
    d.set_defaults(func=cmd_dump)

    dc = sub.add_parser("decrypt", help="decrypt a DoubaoWork SQLCipher database (optional WAL overlay)")
    dc.add_argument("input")
    dc.add_argument("-o", "--output", required=True)
    dc.add_argument("--passphrase", action="append", help="literal passphrase such as x\"HEX\" (repeatable)")
    dc.add_argument("--hex-key", action="append", help="64-hex key material; wrapped into x\"HEX\" automatically")
    dc.add_argument("--scan-pid", type=int, help="Windows: scan this PID for PRAGMA key statements")
    dc.add_argument("--wal", action="store_true", help="also decrypt and overlay <input>-wal frames")
    dc.set_defaults(func=cmd_decrypt)

    t = sub.add_parser("transcript", help="build a readable transcript from dfindexeddb JSONL dumps")
    t.add_argument("inputs", nargs="+")
    t.add_argument("-o", "--output", required=True)
    t.set_defaults(func=cmd_transcript)

    c = sub.add_parser("conversations", help="list conversations from overall-v2 records")
    c.add_argument("inputs", nargs="+")
    c.add_argument("-o", "--output")
    c.set_defaults(func=cmd_conversations)

    s = sub.add_parser("scan-keys", help="Windows: find SQLCipher key pragmas in a process memory image")
    s.add_argument("pid", type=int)
    s.set_defaults(func=cmd_scan_keys)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
