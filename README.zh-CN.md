<div align="center">

# MCP Permit

**给 MCP 工具调用加上失败关闭的策略代理、人工审批与本地审计。**

[English](README.md) ·
[配置说明](docs/configuration.md) ·
[架构](docs/architecture.md) ·
[安全模型](docs/security.md)

</div>

MCP Permit 位于 MCP Client 与 MCP stdio Server 之间。它检查每一次
`tools/call`：拒绝的请求不会写入上游，敏感操作可以等待持久化的人工审批，
每次决定都会写入本地 SQLite 审计库。

```text
MCP Client ── tools/call ──▶ MCP Permit ── allow/approved ──▶ MCP Server
                                │
                                ├─ deny/reject/expire ──▶ JSON-RPC 错误
                                ├─ ask ──▶ 一次性操作员审批
                                └─ audit ──▶ 本地 SQLite
```

> 当前状态：**0.2.0 alpha**。它是本地防护工具，不是操作系统沙箱，也不能代替
> 最小权限控制。

## 快速开始

需要 Python 3.10 或更新版本。在源码目录运行：

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
mcppermit init
mcppermit check
mcppermit start
```

macOS/Linux 使用 `source .venv/bin/activate`。

`init` 会生成 `mcppermit.toml` 和 `.mcppermit/approval.key`。初始配置启动的是
内置安全模拟 Server，不会读取真实文件或执行 Shell。接入真实 MCP Server
前，请替换 `server.command`，并按实际工具重写规则。

离线演示：

```bash
python examples/run_demo.py
```

## 接入 MCP Client

将 Client 原本启动 Server 的命令改为 `mcppermit`，并传入 `start` 与配置文件的
绝对路径：

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/absolute/path/to/mcppermit",
      "args": [
        "start",
        "--config",
        "/absolute/path/to/mcppermit.toml"
      ]
    }
  }
}
```

配置示例：

```toml
version = 1
default = "deny"

[server]
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]

[audit]
database = ".mcppermit/audit.db"
log_arguments = false
redact_keys = ["session_id"]

[approval]
enabled = true
timeout_seconds = 60
token_file = ".mcppermit/approval.key"

[[rules]]
id = "block-secret-files"
tool = "read_file"
action = "deny"
when.path = [".env", "**/.env", "**/.env.*", "**/.ssh/**"]

[[rules]]
id = "allow-project-docs"
tool = "read_file"
action = "allow"
when.path = ["docs/**", "README.md"]

[[rules]]
id = "approve-shell"
tool = "execute_shell"
action = "ask"
```

规则从上到下匹配，第一条命中生效，默认动作是 `deny`。完整字段、环境变量和
覆盖优先级见[配置说明](docs/configuration.md)。

## 人工审批

命中 `ask` 后会创建一个带唯一 ID 的持久化请求。审批人明确批准并且代理原子
消费该审批之前，调用不会转发给上游。

在另一个终端操作：

```bash
mcppermit approvals --config /absolute/path/to/mcppermit.toml
mcppermit approve APPROVAL_ID --config /absolute/path/to/mcppermit.toml
mcppermit reject APPROVAL_ID --config /absolute/path/to/mcppermit.toml
```

审批 ID 只是标识，不是凭证。`approve` 和 `reject` 从
`approval.token_file` 读取操作员密钥，密钥不会作为命令行参数传入。审批只能
使用一次；拒绝、过期、已消费或审批服务故障都会失败关闭。多个待审批调用会
相互隔离。

## 审计与导出

默认只记录元数据、决定、结果、审批状态、耗时和参数名，不记录参数值。开启
`log_arguments` 后，参数会递归脱敏常见密钥字段与文本模式，并叠加
`redact_keys` 中的自定义字段。

```bash
mcppermit audit --config mcppermit.toml --limit 20
mcppermit audit --config mcppermit.toml --decision deny --json
mcppermit audit --config mcppermit.toml --format csv --output audit.csv
mcppermit audit --config mcppermit.toml --limit 100 --offset 100
```

支持按工具、决定、结果、起止时间筛选。审计会区分“策略允许”和“上游执行
成功”：被允许的调用也可能因上游错误而记录为 `error`。

脱敏是尽力保护，不保证任意自由文本中的未知格式密钥都能识别。请把审计数据库
也视为敏感数据。

## 兼容旧版 YAML

原有流程仍然可用：

```bash
mcppermit validate policy.yaml
mcppermit run --policy policy.yaml --db .mcppermit/audit.db -- your-server
```

`run` 对 `ask` 默认失败关闭；只有显式传入 `--approval allow` 才会自动放行。
新项目建议使用 `start`。

## 安全边界

- 只保护 stdio、换行分隔 JSON-RPC 中的 `tools/call`，不是通用 MCP 反向代理，
  也不是 OS 沙箱。
- 其他 JSON-RPC 消息会直接转发；上游进程在策略判断前就已启动，可能绕过
  `tools/call` 执行操作。
- 路径规则只做词法规范化，不解析符号链接，也无法预测 Server 的所有解码
  方式。
- 脱敏覆盖嵌套对象、数组、常见字段、Bearer/Basic、URL 凭据、赋值模式和私钥
  块，但新格式仍可能漏检。
- 能读取操作员密钥并写入数据库的同系统账号进程属于本地信任边界。
- SQLite 审计库与审批库没有加密，请保护文件和密钥权限。

完整威胁边界见[安全模型](docs/security.md)。

## 开发

```bash
pip install -e ".[dev]"
ruff check src tests examples
mypy --no-incremental
pytest
python -m build
```

测试覆盖官方 `mcp` Python Client 的真实 stdio 交互、并发审批与重放、递归
脱敏，以及 CLI 子进程流程。

参与方式见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全问题见
[SECURITY.md](SECURITY.md)。

## License

[Apache License 2.0](LICENSE)
