# subknit

**零依赖的自定义 Subagent（`.claude/agents/*.md`）与斜杠命令（`.claude/commands/*.md`）安全与路由审计器 — 内置 SARIF 2.1.0 输出与最小权限模板脚手架。**

> English documentation: [README.md](README.md)

## 解决什么痛点？

越来越多团队把 Claude Code / Codex / Cursor 的自定义 Subagent 和斜杠命令直接提交进 Git 仓库共享。但一个微小的 YAML Frontmatter 疏忽就会埋下高危隐患：

- 只读代码审查 / 调研 Subagent 忘了声明 `tools:` 或误给了 `Bash` / `Write` / `Edit`（`SA002`）
- 仓库里误提交了跳过人工审批的 `permissionMode: bypassPermissions` 或 `dontAsk`（`SA003`）
- 斜杠命令正文里混入危险的预处理 Shell 钩子，如 `` !`curl ... | sh` `` 或读取 `.env`/`.ssh`（`SA004`）
- 多个 Subagent 的 `description` 触发描述高度雷同，导致主控 Agent 路由混乱（`SA006`）
- 缺少 `maxTurns` 上限导致死循环烧 Token，或固定了已退役的旧模型（`SA005` / `SA007`）

## 核心规则（`SA001`–`SA008`）

| 规则 | 级别 | 检测内容 |
|---|---|---|
| `SA001` | `HIGH` | 缺失 YAML Frontmatter、`name` 或过短的 `description`（< 15 字符） |
| `SA002` | `HIGH` | 只读/审查/调研类 Subagent 省略 `tools:` 限制或授予 `Bash`/`Write`/`Edit`/`*` |
| `SA003` | `HIGH` | 仓库中提交了 `permissionMode: bypassPermissions` 或 `dontAsk` |
| `SA004` | `HIGH` | 正文包含高危 Shell 预执行钩子（`curl`/`wget`/`rm -rf`/`sudo`/`printenv`/`.ssh`/`.env`） |
| `SA005` | `MEDIUM` | 未设置或过大的 `maxTurns`（`<= 0` 或 `> 50`） |
| `SA006` | `MEDIUM` | 多个 Subagent 的触发描述余弦相似度 >= 60%，路由歧义 |
| `SA007` | `MEDIUM` | Frontmatter 固定了已退役旧模型（如 `claude-2.1`、`claude-3-sonnet-20240229`、`gpt-3.5-turbo`） |
| `SA008` | `LOW` | Subagent 提示词正文超过 2,000 估算冷启动 Token |

## 快速上手

```bash
# 使用 Go 1.22+ 安装
go install github.com/zhaizhoux/subknit/cmd/subknit@latest

# 运行内置离线演示（高危定义 vs 最小权限模板对比）
subknit demo

# 扫描仓库 .claude 目录并在出现 HIGH 风险时阻断 CI
subknit scan .claude --fail-on high

# 导出 SARIF 2.1.0 接入 GitHub Code Scanning
subknit scan .claude --format sarif > subknit.sarif

# 一键生成 100/100 Grade A 最小权限 Subagent 模板（reviewer | researcher | fixer）
subknit init --role reviewer --out .claude/agents/pr-security-reviewer.md
```

## 开源协议

[MIT](LICENSE)
