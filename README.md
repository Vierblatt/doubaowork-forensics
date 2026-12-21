# doubaowork-forensics

[![CI](https://github.com/Vierblatt/doubaowork-forensics/actions/workflows/ci.yml/badge.svg)](https://github.com/Vierblatt/doubaowork-forensics/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)

豆包工作（DoubaoWork 桌面端）本地数据的**只读取证工具包**：解析 Chromium IndexedDB 同步缓存、还原 fork 版 SQLCipher 的页/WAL 加密参数并解密数据库、从运行进程内存中定位 `PRAGMA key` 语句。

> 仅用于你在自己设备上、经授权的研究与数据可携带性用途。请勿用于他人设备或未经许可的数据。

## 功能

- **IndexedDB 同步缓存提取**：薄封装 Google [dfindexeddb](https://github.com/google/dfindexeddb)，把 `chrome_doubaowork-chat_0.indexeddb.leveldb` 之类的目录 dump 为 JSONL。
- **工作会话转录**：从 `mainTaskDataMap` 的 `sentMessages` / `receivedMessages` 中提取文本块、TTS 文本、摘要与 `moa_task_` 任务清单，跨版本去重保留最长文本，输出 Markdown 风格纯文本。
- **会话清单**：解析 `conversation-list-data-overall-v2`，得到会话标题、所属项目、时间戳。
- **SQLCipher 密钥发现（Windows）**：扫描运行中进程的可读内存，匹配 `PRAGMA key = 'x"<64hex>"'` 字面量。
- **数据库解密**：AES-256-CBC 逐页解密并重建可被标准 `sqlite3` 打开的镜像；自动判定候选口令、支持 WAL 帧解密与合并。

## 背景：三层存储模型

| 层 | 位置 | 内容 | 生命周期 |
|---|---|---|---|
| 办公 IM SDK 库 | `User Data/sdk_storage/<uid>/*.db` | SQLCipher 加密的 messages/im/settings 等（内嵌飞书同款 IM SDK 建的空表） | 持久，普通用户未必有数据 |
| 工作会话同步缓存 | `User Data/Default/IndexedDB/chrome_doubaowork-chat_0.indexeddb.leveldb` | 当前活跃工作会话的完整消息（明文） | leveldb compaction 后旧会话被清除 |
| 服务端历史 | 云端 | 全部会话正文 | 本地无缓存时只能通过客户端拉取 |

普通聊天与 AI 员工对话的持久历史不在上述 SQLCipher 库中；详见 [docs/architecture.md](docs/architecture.md)。

## 还原出的 SQLCipher 变体参数

| 项目 | 值 |
|---|---|
| 页大小 | 4096 |
| reserved-space 头字段 | 32（不要改成 16，autovacuum pointer-map 页位置依赖它） |
| 口令 | `PRAGMA key = 'x"<64hex>"'` 解析后得到的 66 字符字面量 `x"<64hex>"` |
| KDF | PBKDF2-HMAC-SHA512(口令, salt = 库文件前 16 字节, 迭代 4000, dkLen 32) |
| 加密 | AES-256-CBC，无 HMAC |
| 页布局（页 ≥ 2） | 密文 `[0:4080]`，IV = 页尾 16 字节 `[4080:4096]` |
| 页布局（页 1） | `[0:16]` 为明文 salt，密文 `[16:4080]`，IV 仍在页尾 |
| WAL 帧 | 24 字节头 + 4096 字节加密页，布局同页；只应用到最后一个 commit 帧 |

更多推导过程与踩坑记录见 [docs/sqlcipher-notes.md](docs/sqlcipher-notes.md)。

## 安装

```bash
git clone https://github.com/Vierblatt/doubaowork-forensics.git
cd doubaowork-forensics
python -m pip install -e .
# 可选：IndexedDB dump 需要 dfindexeddb
python -m pip install dfindexeddb
```

Windows 10/11，Python 3.10+。运行测试：`python -m pytest`。

## 快速开始

以下路径以默认安装位置为例，请替换 `<uid>` 为你的实际目录。

### 1. 列出进程并扫描密钥（Windows）

```powershell
Get-Process | Where-Object { $_.Name -match 'Doubao' } | Select-Object Id,Name
dwb-forensics scan-keys <PID>
# PRAGMA key = 'x"<64hex>"'
```

### 2. 解密数据库（自动合并 WAL）

```powershell
$db = "$env:LOCALAPPDATA\DoubaoWork\User Data\sdk_storage\<uid>\messages.db"
dwb-forensics decrypt $db -o out/messages.plain.db --hex-key <64hex> --wal
```

或直接传内存扫描到的字面量：`--passphrase 'x"<64hex>"'`。输出文件可用任意 SQLite 工具打开。

### 3. dump IndexedDB 并生成工作会话转录

```powershell
$store = "$env:LOCALAPPDATA\DoubaoWork\User Data\Default\IndexedDB\chrome_doubaowork-chat_0.indexeddb.leveldb"
dwb-forensics dump-indexeddb $store -o out/workchat.jsonl
dwb-forensics transcript out/workchat.jsonl -o out/workchat_transcript.txt
dwb-forensics conversations out/workchat.jsonl -o out/conversations.json
```

## 作为库使用

```python
from doubaowork_forensics import sqlcipher_kit as sk, transcript as tr

plain, used, key = sk.decrypt_database_bytes(open('messages.db','rb').read(), ['x"<64hex>"'])
open('messages.plain.db','wb').write(plain)

recs = list(tr.load_jsonl('out/workchat.jsonl'))
print(tr.render_transcript(tr.collect_sessions(recs)))
```

## 命令一览

| 命令 | 说明 |
|---|---|
| `dump-indexeddb PATH -o OUT` | 调用 dfindexeddb 导出 JSONL |
| `decrypt INPUT -o OUT [--hex-key HEX ...] [--passphrase LIT ...] [--scan-pid PID] [--wal]` | 解密整库，可叠加已提交的 WAL 帧 |
| `transcript JSONL... -o OUT` | 生成工作会话文本 |
| `conversations JSONL... [-o OUT]` | 导出会话清单 JSON |
| `scan-keys PID` | Windows 内存扫描 `PRAGMA key` |

## 项目结构

```text
src/doubaowork_forensics/
  sqlcipher_kit.py    # KDF、页面/WAL 解密、候选口令评分、镜像合并
  memory_scan.py      # Windows ReadProcessMemory 扫描 PRAGMA key
  transcript.py       # IndexedDB JSONL -> 会话/消息转录
  indexeddb_tools.py  # dfindexeddb 子进程封装
  cli.py              # dwb-forensics 命令行
tests/                # 合成数据单元测试，不依赖真实用户数据
docs/                 # 架构与格式笔记
```

## 已知限制

- 内存扫描仅支持 Windows（依赖 Win32 API）。
- IndexedDB dump 依赖第二方包 `dfindexeddb`，不随本项目分发。
- 关闭（或经 compaction 淘汰）的工作会话正文不再保留在本地同步缓存中，仅标题/项目归属可从会话清单获得。
- 测试使用构造的合成页，未包含任何真实密钥或用户数据；请勿在 issue 中粘贴解密的个人数据。

## 贡献

欢迎 issue 与 PR，请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。安全相关问题按 [SECURITY.md](SECURITY.md) 私下报告。

## 许可证

[MIT](LICENSE)。本项目与字节跳动/豆包官方无关，仅为独立研究实现。
