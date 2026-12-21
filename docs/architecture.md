# 架构与数据流

```text
DoubaoWork 客户端
├── User Data/Default/IndexedDB/
│   ├── chrome_doubaowork-chat_0.indexeddb.leveldb      ← 活跃工作会话同步缓存（明文）
│   ├── chrome_doubaowork-launcher_0.indexeddb.leveldb  ← 启动器状态、会话清单
│   └── chrome_doubaowork-background_0.indexeddb.leveldb
├── User Data/sdk_storage/<uid>/                         ← 内嵌办公 IM SDK（SQLCipher）
│   ├── messages.db / im.db / settings.db / resource.db
│   └── common.db                                        ← 明文元数据
└── User Data/aha/users/<uid>/profile_explorer/IndexedDB ← 内嵌浏览器（多为 trace 遥测）
```

## 处理管线

```text
leveldb 目录 ──dfindexeddb──▶ JSONL
                                  │
                 ┌────────────────┴─────────────────┐
                 ▼                                  ▼
       transcript.collect_sessions          conversations_from_records
       (mainTaskDataMap 消息)                (overall-v2 会话清单)
                 │                                  │
                 ▼                                  ▼
       可读工作会话转录.txt                     conversations.json
```

```text
运行中的 DoubaoWork.exe
        │ ReadProcessMemory（Windows）
        ▼
memory_scan.scan_process_for_keys ──▶ PRAGMA key = 'x"<64hex>"'
        │
        ▼
sqlcipher_kit.decrypt_database_bytes
   ├─ score_passphrase：用候选口令派生的密钥试解前若干页，合法 B-tree 页 ≥3 则判定命中
   ├─ decrypt_page：逐页 AES-256-CBC，重建 SQLite 头/零填充保留区
   └─ decrypt_wal_bytes + merge_wal_into_image：合并已提交 WAL 帧
        │
        ▼
标准 SQLite 镜像（可被 sqlite3 / DB Browser 打开）
```

## 模块职责

| 模块 | 职责 | 平台 |
|---|---|---|
| `sqlcipher_kit` | 纯函数式加密原语，无 IO 依赖（文件封装除外） | 跨平台 |
| `memory_scan` | Win32 `OpenProcess` / `VirtualQueryEx` / `ReadProcessMemory` | Windows |
| `transcript` | 解析 dfindexeddb JSONL，对版本化记录去重合并 | 跨平台 |
| `indexeddb_tools` | 调用外部 `dfindexeddb` 可执行文件 | 跨平台 |
| `cli` | argparse 子命令编排 | 跨平台（`scan-keys` 除外） |
