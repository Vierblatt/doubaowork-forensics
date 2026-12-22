"""Turn dfindexeddb JSONL dumps of DoubaoWork IndexedDB stores into readable transcripts.

The desktop app keeps the *currently active* work sessions in the IndexedDB sync store
(chrome_doubaowork-chat / launcher).  Records are Chrome IndexedDB values with a
mainTaskDataMap: sessionId -> { sentMessages, receivedMessages }.  Each message carries
its text in extra.content_blocks[_v2] / extra.tts_content / extra.brief, plus an optional
moa_task_ checklist in extra.ext.
"""
from __future__ import annotations

import json
import re
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

CJK_RE = re.compile("[\u4e00-\u9fff]")


def has_cjk(text: str) -> bool:
    return bool(text and CJK_RE.search(text))


def texts_from_blocks(cb) -> List[str]:
    """Extract plain text from a content_block(s) structure."""
    out: List[str] = []
    if isinstance(cb, dict):
        blocks = cb.get("values", [])
    elif isinstance(cb, list):
        blocks = cb
    else:
        blocks = []
    for b in blocks:
        if not isinstance(b, dict):
            continue
        content = b.get("content")
        if isinstance(content, dict):
            t = (content.get("text_block") or {}).get("text", "")
            if isinstance(t, str) and t:
                out.append(t)
        for key in ("val", "val_block"):
            v = b.get(key)
            if isinstance(v, str) and has_cjk(v):
                out.append(v)
            elif isinstance(v, dict):
                tv = v.get("text") or v.get("val")
                if isinstance(tv, str) and has_cjk(tv):
                    out.append(tv)
    return out


def format_moa_checklist(raw) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return ""
    try:
        items = json.loads(raw).get("items", [])
    except Exception:
        return ""
    lines = []
    for it in items:
        if isinstance(it, dict):
            mark = "x" if it.get("status") == 3 else " "
            lines.append("- [%s] %s" % (mark, it.get("subject", "")))
    return "\n[任务清单]\n" + "\n".join(lines) if lines else ""


def message_body(m: dict) -> str:
    ex = m.get("extra", {}) if isinstance(m.get("extra"), dict) else {}
    body = "\n".join(texts_from_blocks(ex.get("content_blocks_v2") or ex.get("content_blocks") or ex.get("content_block")))
    body = body or str(ex.get("tts_content") or "") or str(ex.get("brief") or "")
    if not (body and has_cjk(body)):
        return ""
    raw_moa = None
    ext = ex.get("ext", {})
    if isinstance(ext, dict) and isinstance(ext.get("moa_task_"), str):
        raw_moa = ext["moa_task_"]
    if raw_moa is None and isinstance(ex.get("moa_task_"), str):
        raw_moa = ex["moa_task_"]
    moa = format_moa_checklist(raw_moa) if raw_moa is not None else ""
    return body[:12000] + moa


def iter_main_task_maps(node) -> Iterator[dict]:
    """Recursively yield every mainTaskDataMap dictionary in a decoded value."""
    if isinstance(node, dict):
        m = node.get("mainTaskDataMap")
        if isinstance(m, dict):
            yield m
        for v in node.values():
            yield from iter_main_task_maps(v)
    elif isinstance(node, list):
        for v in node:
            yield from iter_main_task_maps(v)


def collect_sessions(records: Iterable[dict]) -> Dict[str, Dict[Tuple[str, Tuple[str, str]], str]]:
    """Merge messages across records/revisions. Key: session -> {(field, (ts, prefix)): body}."""
    sessions: Dict[str, Dict[Tuple[str, Tuple[str, str]], str]] = {}
    for rec in records:
        v = rec.get("value") if isinstance(rec, dict) else None
        if not isinstance(v, dict):
            continue
        for mtdm in iter_main_task_maps(v):
            for sid, task in mtdm.items():
                if not isinstance(task, dict):
                    continue
                sid = str(task.get("sessionId") or sid)
                S = sessions.setdefault(sid, {})
                for fld in ("sentMessages", "receivedMessages"):
                    md = task.get(fld)
                    if not isinstance(md, dict):
                        continue
                    for m in md.values():
                        if not isinstance(m, dict):
                            continue
                        ex = m.get("extra", {}) if isinstance(m.get("extra"), dict) else {}
                        ts = str(ex.get("create_time") or "")
                        body = message_body(m)
                        if not body:
                            continue
                        key = (fld, (ts, body[:60]))
                        prev = S.get(key)
                        if prev is None or len(body) > len(prev):
                            S[key] = body
    return sessions


def render_transcript(sessions: Dict[str, Dict[Tuple[str, Tuple[str, str]], str]]) -> str:
    lines: List[str] = []
    for sid, msgs in sessions.items():
        lines.append("\n########## 工作会话 %s ##########" % sid)
        items = []
        for (fld, k2), body in msgs.items():
            kind = "SENT" if fld == "sentMessages" else "RECV"
            items.append((k2[0], kind, body))
        items.sort(key=lambda x: x[0])
        for ts, kind, body in items:
            lines.append("--- [%s] ts=%s ---\n%s\n" % (kind, ts, body))
    return "\n".join(lines)


def load_jsonl(path: str) -> Iterator[dict]:
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except Exception:
                continue


def conversations_from_records(records: Iterable[dict]) -> List[dict]:
    """Extract the conversation list (title/project timestamps) from overall-v2 records."""
    found: Dict[str, dict] = {}

    def walk(node):
        if isinstance(node, dict):
            if node.get("schema") == "conversation-list-data-overall-v2":
                arr = node.get("data", {}).get("conversations", {})
                vals = arr.get("values", []) if isinstance(arr, dict) else (arr if isinstance(arr, list) else [])
                for c in vals:
                    if isinstance(c, dict) and c.get("conversation_id"):
                        cid = str(c["conversation_id"])
                        upd = float(c.get("update_time") or 0)
                        prev = found.get(cid)
                        if prev is None or upd >= prev["_upd"]:
                            found[cid] = {
                                "_upd": upd,
                                "conversation_id": cid,
                                "name": str(c.get("name") or ""),
                                "project_id": str((c.get("project_reference") or {}).get("project_id") or ""),
                                "create_time": str(c.get("create_time") or ""),
                            }
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for rec in records:
        v = rec.get("value") if isinstance(rec, dict) else None
        if isinstance(v, dict):
            walk(v)
    out = []
    for c in sorted(found.values(), key=lambda x: -x["_upd"]):
        c.pop("_upd", None)
        out.append(c)
    return out
