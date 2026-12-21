# SQLCipher 变体逆向笔记

目标：`DoubaoWork/User Data/sdk_storage/<uid>/*.db`。实现位于 `liblark.dll`（Rust `aha_db` SDK 封装，静态链接 SQLCipher）。

## 1. 从静态字符串到运行期 PRAGMA

在 `liblark.dll` 中可检索到 `PRAGMA key`、`PRAGMA kdf_iter`、`PRAGMA cipher_use_hmac`、`PRAGMA cipher_page_size` 等模板字符串，表明其为可配置的 SQLCipher fork。运行期真正执行的语句出现在进程内存中：

```sql
PRAGMA key = 'x"<64位大写十六进制>"';
PRAGMA kdf_iter = '4000';
PRAGMA cipher_use_hmac = 'OFF';
PRAGMA cipher_page_size = '4096';
```

注意口令外层是单引号、`x` 后是**双引号**：SQLite 解析后得到的口令是 66 字符字面量 `x"<hex>"`，SQLCipher 只把 `x'...'` 当作原始密钥，因此这里走的是 PBKDF2 口令派生路径。

## 2. 关键参数

- KDF：PBKDF2-HMAC-SHA512，迭代 **4000**，dkLen 32；盐为数据库文件前 16 字节。
- 无 HMAC（`cipher_use_hmac = OFF`）。
- 页大小 4096。
- 页密文区 `[0:4080]`，最后 16 字节 `[4080:4096]` 为每页 IV。
- 第 1 页 `[0:16]` 为明文盐，密文从偏移 16 开始。

## 3. 验证方法

无需完整解密即可判定候选口令：用派生的密钥解第 2 页起的若干页，检查首字节是否为合法 B-tree 页类型（2/5/10/13），且单元数、内容起始偏移落在合理范围。命中 ≥3 页即可靠。

## 4. 重建镜像的三个坑

1. **不要改 reserved 字段**：头部偏移 20 的保留区大小原为 32。若擅自改为 16，autovacuum 的 pointer-map 页间隔计算改变，SQLite 会报 `database disk image is malformed`。重建时保持 32，并让每页 4096 字节（尾部用零填充即可）。
2. **freelist 不一致**：若头部 freelist 头/计数可疑可清零偏移 32–39。
3. **WAL**：帧 = 24 字节头 + 4096 字节加密页；页 1 的盐区同样明文。只应用到最后一次 commit（commit 字段非零）的帧；解密结果不是合法 B-tree 页的帧应丢弃。页 1 若由 WAL 提供，可沿用主库页 1 的头部字段或按盐区明文规则拼接。

## 5. 常见误区

- `x"..."` 不是 SQLCipher 原始密钥语法（那是 `x'...'`），别直接拿 32 字节 hex 当 AES 密钥。
- 内存中 64 位 hex 字符串很多，逐一 PBKDF2 成本高；直接搜 `PRAGMA key` 语句最快。
- 解密成功不等于库里有业务数据：先 `select name from sqlite_master` 再数各表行数。
