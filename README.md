# claude-egress-guard

macOS 上的 Claude 出口守卫：让官方 **Claude Code CLI** 和 **Claude Desktop App** 只经一个固定出口联网。出口对不上、代理被换、配置被改，就暂停或结束会话，不会退回直连，也不会换到别的出口。

> English summary: a fail-closed egress guard for the official Claude Code CLI and Claude Desktop on macOS. Each account is pinned to one dedicated local mihomo proxy and one expected exit IP. The guard verifies proxy ownership every 2 s and the real exit IP every 60 s; on mismatch it pauses or stops the session instead of falling back to a direct or different route. Up to two fully isolated instances (account ↔ exit) are supported.

## 它做什么

**终端 CLI 守卫（`claude-official`）**

- 官方 `claude` 在 `sandbox-exec` 里启动，配置目录独立（`~/.claude-official`），不读你原来的 `~/.claude`。
- 发给 Anthropic 的请求固定走 `HTTPS_PROXY=http://127.0.0.1:<proxy_port>`，这个端口由专用 mihomo 进程监听，mihomo 由 launchd 管理。
- 守卫进程看着整个会话进程组：
  - 每 2 秒核对代理进程身份（launchd PID 加 `lsof` 监听归属）以及守卫/代理配置的哈希；
  - 每 60 秒经代理查一次真实出口 IP（ipify、amazonaws 各问一遍），必须等于 `expected_ip`；
  - 出口变了、代理被换、配置被改：立刻结束会话；
  - 两个查询服务都没回应（比如合盖唤醒后网络还没起来）：先 `SIGSTOP` 冻住进程组，等确认出口后自动继续。
- 禁止自动打开系统浏览器。需要登录时，用 `claude-official --browser` 开一个绑定同一出口的专用 Chrome，打开前先核验出口。
- 底部状态栏显示出口和上次核验距今多久。

**Desktop App 守卫（`claude-official-app` + 浮窗）**

- 运行官方 Claude.app 的独立副本 `Claude Guarded.app`：在 ASAR 里注入守卫入口（`patches/`），然后 ad-hoc 重签。官方原包不改动。
- 每个实例的数据目录、隔离 HOME、钥匙串、Chrome profile 都是独立的。
- App 的流量经守卫自己的中继（`relay.py`）转给本实例的专用代理。中继按来源进程鉴权：只接受本实例 App 进程树发起的连接。
- 进程内锁：Chromium 固定代理、Node 的 `net`/`dns`/UDP 锁、Worker/utility 进程继承同一套锁；回环上的其他代理端口（Clash 等）一律拒绝。
- 运行期扫描：定期检查 App 进程树的连接，发现直连或连到其他本机代理的连接就停止 App。
- 两个实例之间九层隔离：端口、代理归属、出口碰撞、账号 UUID/邮箱绑定、浏览器、SSH 分流、目录与符号链接、额度查询。任何一层异常只切断本实例出口，绝不借用另一个实例。
- 外链默认锁定：App 里点开的链接交给守卫，在该实例的专用浏览器里打开。

## 保护范围（请先读）

- 这是同一 macOS 用户内的**运行期守卫**，不是隔离恶意同用户进程的安全边界。
- CLI 的联网会话为了能正常使用工具，只把 Anthropic 流量钉在代理上（`isolate=False`）。会话里的脚本如果绕过代理直连，用的是本机 IP。`NODE_USE_ENV_PROXY=1` 只覆盖支持这个变量的 Node 调用。
- App 的连接扫描有采样间隔，属于事后止损：违规连接最初发出的数据拦不住。
- 补丁只在 Claude Desktop **2.42304.0** 上验证过：`build_candidate` 会核对 `app.asar` 的 sha256，版本不符就拒绝打补丁。其他版本要你自己审阅补丁后，用 `CLAUDE_SOURCE_ASAR_SHA256` 放行。
- 遵守 Anthropic 的服务条款和你所在地的法律是你自己的责任。本项目只管出口一致性，不提供任何代理或节点。

## 要求

- macOS 14+（Apple Silicon 或 Intel），Xcode Command Line Tools（`swiftc`）
- `/usr/bin/python3`（CLI 侧）和 Homebrew Python（App 侧，路径可在配置里改）
- [mihomo](https://github.com/MetaCubeX/mihomo)（`brew install mihomo`）
- 官方 Claude Code CLI（默认 `~/.local/bin/claude`）
- App 守卫：官方 Claude Desktop（`/Applications/Claude.app`）、Google Chrome、Node.js（构建补丁时用）
- 一个出口固定的上游代理节点（http/socks5/vless/trojan/ss）

## 安装

```sh
git clone https://github.com/hellojx852872210-cmyk/claude-egress-guard && cd claude-egress-guard

# 1. 配置：出口 IP、端口、上游节点
mkdir -p ~/.config/claude-egress-guard
cp examples/config.example.json ~/.config/claude-egress-guard/config.json
$EDITOR ~/.config/claude-egress-guard/config.json

# 2. 每个实例一份专用 mihomo 配置（凭据只放在这里，JSON 格式）
mkdir -p ~/.local/share/claude-official && chmod 700 ~/.local/share/claude-official
cp examples/proxy.example.yaml ~/.local/share/claude-official/proxy.yaml
$EDITOR ~/.local/share/claude-official/proxy.yaml
chmod 600 ~/.local/share/claude-official/proxy.yaml

# 3. 先检查，不做任何修改
python3 install.py check

# 4. 终端守卫
python3 install.py cli
claude-official --doctor
claude-official-check          # 网络保护自检
claude-official                # 启动受守卫的 Claude Code

# 5.（可选）Desktop App 守卫
./build.sh
CLAUDE_SOURCE_APP=/Applications/Claude.app python3 -m patches.build_candidate   # 生成 build/Claude Guarded Candidate.app
python3 install.py app
claude-official-app
```

第二个实例的 `proxy.yaml` 放在 `~/.local/share/claude-official-<name>/`（也可以在配置里用 `proxy_support` 指定）。

### 配置字段

| 字段 | 说明 |
| --- | --- |
| `instances[].name` | 实例名（小写）。第一个实例同时也是终端 CLI 用的实例 |
| `instances[].expected_ip` | 唯一接受的出口 IP |
| `instances[].proxy_port` | 专用 mihomo 的回环端口 |
| `instances[].relay_port` | App 守卫中继端口 |
| `instances[].node` | 上游节点的 `name/type/server/port[/sni]`，必须和 `proxy.yaml` 完全一致 |
| `instances[].timezone` | 传给 App 的时区（建议和出口所在地一致） |
| `instances[].pinned_account_uuid` / `pinned_email` | 可选，把实例钉死在某个账号上 |
| `forbidden_local_ports` | 本机其他代理的端口（Clash 等），一律不准连 |
| `official_cli` / `python` | 官方 CLI 路径、App 侧使用的 Python |

守卫对 `proxy.yaml` 的要求：只有一个节点，`rules` 只有一条 `MATCH,<节点名>`，`bind-address: 127.0.0.1`，不开 TUN、DNS、局域网和控制端口，不允许 `proxy-groups`、`providers` 或 `dialer-proxy`，`skip-cert-verify` 不能为 true。任何放宽都会让守卫拒绝启动。

## 测试

```sh
./run_tests.sh
```

测试只用 `testdata/config.json`（文档保留 IP 段），设置了死端口代理，不连外网。

## 目录

```
egress_config.py        共享配置与 mihomo 校验（CLI/App 两侧各装一份相同副本）
cli-guard/              终端守卫：launcher / guard / browser_guard / statusline / check-network
controller.py           App 守卫主控（每实例一个进程）
relay.py exit_health.py core.py instances.py usage.py instance_browser_guard.py browser_hold.py
Guard.swift             浮窗（读安装时写入的 instances.json）
patches/                注入 Claude Desktop 的守卫入口、构建与重签脚本
isolation/              独立钥匙串、本地数据导入、能力检查
install.py              安装器（check / cli / app）
```

## License

MIT
