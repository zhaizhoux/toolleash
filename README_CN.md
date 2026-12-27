# toolleash

**面向 Claude Code（`PreToolUse`）、Cursor 与 Codex CLI 的亚 3ms 级工具执行防火墙、工作区路径牢笼与 SHA-256 哈希链防篡改审计 Hook —— 零外部依赖单二进制 Go CLI。**

## 核心特性

- **原生兼容 Claude Code Hook 协议**：直接读取 stdin JSON 并输出标准 `hookSpecificOutput`（`allow` / `ask` / `deny`）。
- **18 条零配置内置规则（`TL001`–`TL018`）**：覆盖破坏性 `rm -rf`、`git push --force`、`DROP DATABASE`、`terraform destroy`、`curl | bash`、读取 `~/.ssh`/`.env` 及外传凭据。
- **工作区路径牢笼 + 自定义策略**：通过 `toolleash.json` 与 `--workspace` 禁止越权读写，支持 `--dry-run` 影子模式。
- **SHA-256 哈希链防篡改审计日志**：`toolleash verify-log` 秒级校验日志是否被篡改。

```bash
go install github.com/zhaizhoux/toolleash/cmd/toolleash@latest
toolleash demo
toolleash install --target .claude/settings.json
```

## 开源协议

MIT License
