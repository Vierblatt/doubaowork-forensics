# 更新日志

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 与 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.1.0] - 2026-12-22

### Added

- 初始开源版本。
- `sqlcipher_kit`：PBKDF2-HMAC-SHA512(4000 轮) 密钥派生、AES-256-CBC 页面解密、候选口令评分、WAL 帧解密与镜像合并。
- `memory_scan`：Windows 进程内存 `PRAGMA key` 扫描。
- `transcript`：IndexedDB JSONL → 工作会话转录与会话清单提取。
- `dwb-forensics` 命令行：`dump-indexeddb` / `decrypt` / `transcript` / `conversations` / `scan-keys`。
- 合成数据单元测试与 GitHub Actions CI。
