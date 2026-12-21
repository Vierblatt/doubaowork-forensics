# 贡献指南

感谢参与 doubaowork-forensics！

## 开发环境

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
python -m pip install -e '.[dev]'
python -m pytest
```

## 提交规范

- 分支命名：`feat/<topic>`、`fix/<topic>`、`docs/<topic>`。
- 提交信息遵循 [Conventional Commits](https://www.conventionalcommits.org/)：`feat:`、`fix:`、`docs:`、`test:`、`chore:`。
- 每个 PR 只做一件事，附上动机与验证方式。
- 新功能必须带单元测试；测试数据必须是合成的，**严禁提交真实密钥、数据库、聊天记录或任何个人数据**。
- 代码风格：PEP 8、4 空格缩进、类型标注、公开函数写 docstring。CI 会运行 `pytest`。

## 报告问题

使用 issue 模板描述：现象、复现步骤、预期结果、实际结果、Python 版本与系统版本。粘贴日志前请脱敏。

## 行为准则

参与即表示同意遵守 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。
