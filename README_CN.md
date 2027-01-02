# toolleash

[![CI](https://github.com/zhaizhoux/toolleash/actions/workflows/ci.yml/badge.svg)](https://github.com/zhaizhoux/toolleash/actions/workflows/ci.yml)
[![在线演练场](https://img.shields.io/badge/%E5%9C%A8%E7%BA%BF%E6%BC%94%E7%BB%83%E5%9C%BA-Live_Playground-fb7185?logo=googlechrome&logoColor=white)](https://zhaizhoux.github.io/toolleash/)

[English Documentation (README.md)](README.md)

<p align="center">
  <img src="./assets/demo.svg" alt="toolleash 演示：亚 3ms PreToolUse 防火墙与 SHA-256 防篡改审计日志" width="100%"/>
</p>

**面向 Claude Code（`PreToolUse`）、Cursor 与 Codex CLI 的亚 3ms 级工具执行防火墙、工作区路径牢笼与 SHA-256 哈希链防篡改审计 Hook —— 零外部依赖单二进制 Go CLI。**

> **[打开零安装浏览器在线演练场 →](https://zhaizhoux.github.io/toolleash/)** — 100% 本地前端实时测试全部 18 条规则（`TL001`–`TL018`）、工作区路径牢笼（`TL-JAIL`）与 SHA-256 哈希链防篡改告警，无需安装或上传数据。

## 核心特性

- **原生兼容 Claude Code Hook 协议**：直接读取 stdin JSON 并输出标准 `hookSpecificOutput`（`allow` / `ask` / `deny`）。
- **18 条零配置内置规则（`TL001`–`TL018`）**：覆盖破坏性 `rm -rf`、`git push --force`、`DROP DATABASE`、`terraform destroy`、`curl | bash`、读取 `~/.ssh`/`.env` 及外传凭据。
- **工作区路径牢笼 + 自定义策略**：通过 `toolleash.json` 与 `--workspace` 禁止越权读写，支持 `--dry-run` 影子模式。
- **SHA-256 哈希链防篡改审计日志**：`toolleash verify-log` 秒级校验日志是否被篡改。

```bash
# Homebrew (macOS / Linux，无需安装 Go 环境)
brew install zhaizhoux/tap/toolleash

# 或使用 Go 安装（全平台预编译二进制见 GitHub Releases）
go install github.com/zhaizhoux/toolleash/cmd/toolleash@latest
toolleash demo
toolleash install --target .claude/settings.json
```

---

## 相关零依赖 AI Agent 工程工具矩阵

支持 Homebrew（`brew tap zhaizhoux/tap`）或 Go 一键安装，同属纯 Go 标准库零依赖的 AI 编程助手工具套件：

| 工具 | 解决的核心痛点 | 在线体验 / 安装 |
| :--- | :--- | :--- |
| **[`mcpcast`](https://github.com/zhaizhoux/mcpcast)** | 一次编写 MCP 配置 -> 确定性编译同步至 **Claude Code / Cursor / VS Code / Windsurf / Codex TOML** + 7 项安全审计 | [在线 Playground](https://zhaizhoux.github.io/mcpcast/) · `brew install zhaizhoux/tap/mcpcast` |
| **[`ruleweld`](https://github.com/zhaizhoux/ruleweld)** | 一次编写编码规则 -> 编译至 `CLAUDE.md`、`.cursor/rules/*.mdc`、`AGENTS.md`、Copilot 与 Windsurf + SARIF 2.1.0 CI 门禁 | [在线 Playground](https://zhaizhoux.github.io/ruleweld/) · `brew install zhaizhoux/tap/ruleweld` |
| **[`mojiguard`](https://github.com/zhaizhoux/mojiguard)** | 拦截大模型工具调用中的 `\uXXXX` 转义泄漏、单半字节中日韩字符漂移、乱码与 BiDi 隐藏字符 | `brew install zhaizhoux/tap/mojiguard` |
| **[`repoknit`](https://github.com/zhaizhoux/repoknit)** | 基于 `--budget` Token 预算与 BM25 + `git diff` 相关性排序的代码库打包器（5 语言符号骨架 + 自动密钥脱敏） | `brew install zhaizhoux/tap/repoknit` |
| **[`toolleash`](https://github.com/zhaizhoux/toolleash)** | 亚 3ms AI Agent 工具调用前防火墙、工作区路径沙箱与 SHA-256 防篡改审计日志 | PreToolUse 安全防火墙 |
| **[`judgeknit`](https://github.com/zhaizhoux/judgeknit)** | LLM-as-a-Judge 评测偏差与校准审计工具（位置翻转、长度偏好、QWK 与离线 SVG 仪表盘） | 零 CDN 仪表盘报告 |

## 开源协议

MIT License

## GitHub Action（CI 审计链自动验签）

3 行 YAML 即可在 CI 中完成 SHA-256 哈希链防篡改验证（自动下载 `v0.2.0` 二进制并做 SHA-256 校验）：

```yaml
- uses: zhaizhoux/toolleash@v0.2.0
  with:
    mode: verify-log
    audit-log: .toolleash-audit.jsonl
```
