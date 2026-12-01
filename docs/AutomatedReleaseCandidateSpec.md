# Unbin v0.1 自动化发行候选证据格式

这是 AI-only GitHub 可分发版本的 **Flash 初审输入**，与 20 项清单的 PASS 标志独立。文件 docs/AutomatedReleaseCandidate.json 只能由真实自动化测试生成，不能预先写虚构通过记录。

## 必需 JSON 字段

- source_fingerprint: 当前源码由 scripts/self_check_gate.py 的 source_fingerprint() 计算所得的64字符 SHA-256。
- signature_kind: 固定为 ad-hoc。
- app_bundle: 当前发行候选的仓库内相对路径，例如 dist/unbin.app。`Contents/Info.plist` 必须含 `RevoSourceFingerprint` 与当前源码一致，`CFBundleExecutable` 与实际执行文件一致，确保签名有效的旧 App 不能冒充当前构建。
- app_executable: 该 App 内实际 ARM64 Release 可执行文件的相对路径。
- app_executable_sha256: 该可执行文件实际字节的 SHA-256。
- release_archive: 实际生成的、可供用户自行上传 GitHub 的 ZIP 在仓库内的相对路径。
- release_archive_sha256: 该 ZIP 实际 SHA-256。
- gui_log: 当前源码、当前签名 App 的 **AI 自动真实 GUI 测试日志**相对路径。
- gui_log_sha256: 对应日志 SHA-256，日志文本必须同时包含当前 source_fingerprint 与可证实的真实 GUI_ACCEPTANCE_PASS。
- full_regression_log: 当前源码的完整已注册回归日志相对路径。
- full_regression_log_sha256: 对应日志 SHA-256，日志必须包含当前 source_fingerprint 和实际 CHECK_PASSED 或 self-check exit_code=0 字样。

机器初审额外独立检查：各证据存在、路径安全、字节散列匹配、可执行文件包含于 App；发布 ZIP 必须逐文件与已签名 .app 的全部资源、Info.plist、脚本及可执行文件字节一致，不得遗漏、添加、重复、替换路径或植入符号链接；codesign --verify --deep --strict 对 App 通过；codesign 输出 Signature=adhoc；GUI 日志确有 GUI_ACCEPTANCE_PASS 且与实际 GUI 操作记录相符；完整回归日志确有 CHECK_PASSED 或 self-check exit_code=0。只写标识、不执行真实测试属于伪造证据，严格禁止。

## 验收要求

1. 源码最终冻结后再构建候选：每次源文件/测试/适配器修改都需重新计算指纹、重新运行受影响测试并更新候选，禁止沿用旧二进制。
2. 不需要 Apple 开发者账号、付费、证书、公证、GitHub 登录/上传；已有脚本使用免费 codesign --sign -。
3. 在现有 Mac 自动化权限范围内，使用真实 App GUI 操作可合法离线测试的自制样本，记录画面及事件，不向用户请求人工点击或输入任何凭据。
4. Gatekeeper 说明必须明确：本版无公证，最终下载用户首次运行可能需要通过系统界面自行允许。开发 Agent 不关闭 Gatekeeper、不修改 TCC、不突破权限。
5. 发版候选证据仅允许在完成真实执行后创建。验证时拒绝符号链接逃逸、错包、旧哈希、无效签名、缺失 GUI 日志、旧回归日志。
6. 此候选经 Flash 独立确认后，仍需 20/20 机器证据核验、3个新 Neon High 终审和主 Agent 有效运行 24h。

该证据格式不是 Github 发布请求，用户无需登录或进行任何发布动作。


## 20 项 PASS 证据规范

docs/StableReleaseReadiness20.json 的每项 PASS 必须带有最新 source_fingerprint，并至少附两种证据：

- 一条 kind: test_log：path 指向仓库 benchmarks/ 内真实测试输出，sha256 对应实际文件；记录还需有真实命令 command、exit_code: 0、最新 source_fingerprint。日志需包含当前源码指纹、该项 RELEASE_ITEM_<ID>_PASS 标记及由实际测试产生的 CHECK_PASSED、TESTS_PASSED 或 self-check exit_code=0。严禁仅手工写标记冒充测试。
- 一条 kind: artifact：path 是由该项测试真实产生并可复核的源码/截图/日志/ZIP/安装包证据，带实际 sha256。不得用无关空文件填充证据。
- Markdown 表格的编号、名称、标准、状态必须逐条与 JSON 一致，不一致视为错误，拒绝发布。
- GUI、签名与最终验收相关的第 15、16、18、20 项额外要求独立的 Ad Hoc 发行候选完整验证通过。
- 仍须保持 Flash 100% → 20/20 → 三次独立 Neon High → 主 Agent 有效运行 24 小时 的原顺序，不得倒置或伪造时间。
