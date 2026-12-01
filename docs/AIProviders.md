# Unbin / Revo Reverse：AI 服务接入说明

> 本文件说明 Unbin v0.1 中可选的 AI 语义分析服务接入方式、授权与隐私边界及使用限制。v0.1 核心静态逆向与源码工程生成完全离线运行，不强制要求配置或登录任何 AI 服务。

## 入口与支持协议

从菜单栏 **Unbin → Settings…**（快捷键 `⌘,`）进入服务配置。可保存多套服务与模型配置（最多 30 套）并一键切换当前激活服务：

- **OpenAI Chat Completions 兼容协议**与 **OpenAI Responses**
- **Anthropic Messages**
- **Google Gemini `generateContent`**
- **本机 OpenAI 兼容服务**（如 LM Studio / Ollama 等 loopback 端点）
- **官方本机 CLI 受限适配**：Codex CLI、Gemini CLI、Antigravity CLI

对于支持标准模型目录接口的供应商，用户可在 **模型**（Model）页主动点击 **读取模型列表**（Fetch Models）并在 **可选模型**（Available Models）下拉列表中选择模型。向非 loopback 服务请求模型目录前会先弹出 **读取模型列表** 确认窗口；目录查询仅按服务商要求携带认证头，不包含任何 IPA、Mach-O、伪代码或研究证据，也不会发起文本生成。并非每个服务商都提供标准模型目录接口。

## 快速连接与内置连接测试

设置页（包含 **外观 / Appearance**、**模型 / Model**、**配置 / Profiles**、**预算 / Budget**、**CLI 工具 / CLI Tools** 五个分页）提供简洁的连接流程：

1. **官方 CLI 预设（Codex / Gemini CLI / Antigravity）**：在 **模型** 页的 **服务**（Provider）菜单（CLI 分组）选择预设或在 **CLI 工具** 页点击 **选用**（Use）后，会自动填充内置协议与 `default` 模型草稿，点击 **启用**（Enable）（或 **配置** 页的 **保存并启用** / Save & Enable）后激活；不读取本地凭据文件，也不会在保存时主动调用模型。
2. **其他 HTTP API 服务**：在 **服务** 菜单选择对应供应商模板后自动填充协议与端点，填写 **模型 ID** 与 API Key 即可。密钥仅在点击 **启用**（或 **保存并启用** / **保存密钥**）、**读取模型列表** 或 **测试**（Test）并确认后写入 macOS Keychain；切换供应商不会静默共享密钥。
3. **内置连接测试**：点击 **测试**（Test）会先弹出 **测试连接**（Test Connection）确认窗口，说明仅发送内置示例且不上传项目数据（远程 API/CLI 调用仍按服务商规则计费）。用户确认后仅发送内置的最小整数加法示例（`projectID=revo-built-in-connection-test`，`binary_sha256` 为全零），不包含任何用户导入的 IPA、二进制、函数伪代码或历史证据；测试响应不会写入研究数据库或导出 ZIP。
4. **可随时取消与真实报错**：连接测试支持随时取消；若请求失败会直接展示真实错误，不会将失败状态视为可用连接。
5. **全部配置、预算与 CLI 工具分页**：点击 **全部配置**（All Profiles）或左侧 **配置**（Profiles）分页可管理多套已保存配置、完整协议/端点/超时、本地自动分析开关与 Keychain 账户/密钥；**预算**（Budget）分页可设置每项目累计 Token 上限；**CLI 工具**（CLI Tools）分页显示本机 CLI 工具状态与官方登录命令。

## API 密钥、隐私隔离与计费边界

- **Keychain 隔离**：API Key 仅保存在 macOS Keychain（服务名 `com.unbin.reverse.model`），不写入 SQLite 项目库、研究 ZIP、生成源码或日志文件。服务模板变更时会重新分配凭据账户，保存层拒绝不同主机共享同一 Keychain 账户。
- **逐次显式授权**：向任何非 loopback 远程服务发送函数伪代码及同镜像关联证据前，应用都会弹出确认对话框，逐次征求用户明确授权；未经授权不发送任何数据。不会上传完整 IPA 或原始二进制文件。
- **计费与配额**：HTTP API 与各官方 CLI 均按各自服务商规则计费。保存配置、获取模型目录或连接测试通过不代表拥有免费额度或不限量使用，请自行核对服务商账单、剩余额度和自动充值规则。

## 本机模型（LM Studio 等）

激活「LM Studio（本机）」配置时，Unbin 会发送严格的 JSON Schema，要求模型返回函数名、用途、依据、不确定性与未解决问题；其他 loopback 服务保留各自兼容格式。

- 模型响应必须包含最终 `choices[0].message.content`；内部 reasoning 字段不会直接转换为推断证据。
- 并非所有本地模型都支持受约束的 JSON Schema 输出；图像提示模型或不支持结构化输出的纯对话模型无法生成有效的 `Inferred` 语义证据。

## 官方 CLI 接入说明

### ChatGPT / Codex CLI

用户可自行安装并登录官方 Codex CLI：

```bash
npm install -g @openai/codex
codex login
codex login status
```

在设置页选择 **Codex CLI** 模板后，应用通过非交互只读参数调用官方 `codex exec`，并在隔离临时目录中传递受限输入与 JSON Schema。调用前会通过 `codex login status` 核查 ChatGPT 登录状态，若检测到 API Key 登录方式则拒绝调用，以避免按量 API 账单误记为订阅用量。Unbin 不读取或转存 Codex OAuth 文件。

### Gemini CLI 与 Antigravity CLI

- **Gemini CLI**：调用官方 `@google/gemini-cli`（`--prompt`、`--output-format json`、`--approval-mode plan`、`--sandbox`）。
- **Antigravity CLI**：调用官方 `agy` CLI（`--input-format stream-json`、`--output-format stream-json`、`--json-schema`、`--mode plan`、`--sandbox`、`--disable-slash-commands`）。
- 两者均由用户通过各自官方客户端管理登录；Unbin 不读取或导出 OAuth 凭据，且在隔离临时目录运行时会剥离继承的 API/Vertex 凭据环境变量，避免意外切换到按量计费通道。
- 官方参考文档：
  - <https://geminicli.com/docs/cli/headless/>
  - <https://geminicli.com/docs/get-started/authentication/>
  - <https://antigravity.google/docs/cli/headless/>
  - <https://antigravity.google/docs/getting-started>

### Claude 订阅与官方 API 额度

Claude Code 官方客户端可由用户按官方流程登录，Unbin 不读取、转存或代理 Anthropic OAuth 令牌，也不将 Claude Code 作为通用第三方 HTTP API 代理。如需在 Unbin 中使用 Claude 模型，请通过 Anthropic Console 创建 API Key，并在设置页选择 **Anthropic Messages** 协议。有关订阅附带 API 额度与合规条款，请参阅官方说明：

- <https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers>
- <https://code.claude.com/docs/en/legal-and-compliance>

## 证据级别与能力边界

- **有界受控推断与对话，非全自主 Agent**：v0.1 提供单次函数级语义推断（`SemanticAnalysisSkill`）以及工作台右侧有界多轮 AI 对话面板（`AgentLoopRuntime` / `WorkbenchAIChatPanel`，默认最多 12 轮、默认只读工具且对写工作区/构建/差分/外发远端调用保持 Fail-Closed 逐项审批，另配只读 `RevoReverse agent` 审计命令）；它不是可任意执行命令或自动修改目标的全自主 Coding Agent。
- **仅产出 `Inferred` 证据**：所有 AI 语义分析结果均严格标记为 `Inferred`，并绑定请求哈希、二进制哈希、镜像 UUID 与函数偏移；不会自动升级为 `Verified`，也不构成源码等价性或行为等价性证明。
- **可选能力边界**：在 v0.1 AI-only 离线可分发版本中，本地/远端 AI 推理属于可选增强能力；未配置或未授权时，应用默认 fail-closed 拒绝外发，核心静态反编译、约束求解与源码工程导出功能不受影响。
