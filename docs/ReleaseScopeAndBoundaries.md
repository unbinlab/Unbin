# Unbin / Revo Reverse v0.1 稳定版能力边界、支持格式与用户须知

本文档定义 Unbin v0.1 首个稳定版本的支持平台、真实能力范围、明确限制、非目标以及用户安全须知。所有描述均以当前代码库与实测证据为准，不夸大任何未实现或有界能力。

## 1. 支持平台与运行前提

- **目标运行平台**：Apple Silicon（ARM64）macOS 14 及以上版本。
- **外部工具链依赖（非内置）**：
  - **Ghidra 12.2 + OpenJDK 25**：用于真实静态反编译、函数列表提取、静态调用图与 P-code 仿真切片。
  - **Z3 5.3.3**：用于 Engine 4 有界有符号/无符号位向量（`QF_BV`）约束求解。
  - **Frida（可选，受限）**：仅用于经用户显式授权的本地 macOS ARM64 可执行文件动态块覆盖与直链原生依赖追踪。
  - **Xcode Command Line Tools / `clang` / `make` / `cmake`**：用于独立 C 源码工程的 clean-room 编译验证。
  - 上述工具均不内置于 `.app` 包中，应用不会在未经用户同意的情况下静默下载或安装外部依赖。

## 2. 支持与拒绝的输入格式

| 格式 | 支持状态 | 允许的操作范围 | 明确限制 |
|---|---|---|---|
| **iOS `.ipa`** | 支持（仅静态） | 安全解包、元数据识别、资源目录索引、FairPlay DRM/加密检测、Mach-O 依赖分析、Ghidra 静态分析、静态调用图、C 源码工程重建（`Derived`）、离线 ZIP 证据导出 | **严禁本地执行**；不支持 iOS 运行时/UIKit 仿真；`cryptid=1` 加密镜像无法完整反编译 |
| **macOS ARM64 Mach-O / `.app` 应用包** | 支持（静态 + 受控本地有界动态） | 以上全部静态能力（`.app` 包安全解析 `Contents/MacOS/<CFBundleExecutable>` 与 `Contents/Resources`，含符号链接边界约束）+ 经用户逐次显式授权的有界行为差分、CEGIS 有限域归纳合成、Frida/LLVM 差分与直链动态切片、主动自动机学习 | 不提供 OS 沙箱；仅允许用户显式授权且 SHA-256 未被篡改的本地可执行文件；`.app` 包内无有效 Mach-O 或路径穿越将 Fail-Closed 拒绝 |
| **有效 PE/COFF（`.exe`/`.dll`/`.sys`，x86/x64/ARM64）与 ELF（`.elf`/`.so`，x86/x86_64/ARM/AArch64/RISC-V/MIPS/PowerPC/LoongArch）** | 支持（仅只读静态分析） | GUI 导入预检（`ImportPreflight` 仅放行有效 MZ+PE / ELF 魔数头）与 CLI/MCP 只读静态解析（节表、熵值、导入/导出、安全缓解、跨目标 C/C++ 候选与隔离交叉构建可行性评估） | **严禁本地执行**；不提供 PE/ELF 行为验证或原生交叉运行时；伪造或损坏的 `.exe`/`.elf` 仍 Fail-Closed 拒绝 |
| **Android `.apk`/`.dex`、Electron `.asar`、Java `.jar`/`.class`、`.NET/CIL`、WebAssembly `.wasm`、Python `.pyc`、Unity IL2CPP、原始固件与 Flutter/Dart AOT** | 支持（仅 CLI/MCP 只读静态分析；GUI 预检暂拒绝） | 通过 `RevoReverse cli` / 只读 MCP 工具（共 12 个内置只读后端及专用格式检查器）解析清单、节/段、符号、依赖、源码候选导出与非执行语法检查（如 `node --check`、`javac`） | **严禁本地执行**；GUI `ImportPreflight` 对上述 CLI/MCP 专用格式均保持 Fail-Closed 拒绝；缺失外部工具（如 `jadx`/`apktool`/`dotnet`/`wabt`）时诚实报告且不自动安装 |
| **损坏包 / 路径穿越 / 符号链接逃逸 / 歧义元数据 / 未支持格式** | **拒绝（Fail-Closed）** | 导入与导出均拒绝并保留清晰诊断信息 | 不允许覆盖或逃逸工程目录 |

## 3. 核心能力边界与非目标（Non-Goals）

### 3.1 第三方 IPA 源码重建不保证原始行为等价
- **明确声明**：Unbin 生成的独立 C 源码工程（`Makefile` / `CMakeLists.txt` / `src/*.c` / `include/*.h`）是基于 Ghidra 静态反编译与确定性修复规则产出的**研究性重建产物（`Derived`）**，**不是原始源代码，也不保证与原始二进制（尤其是第三方 iOS IPA）行为等价**。
- 第三方 iOS IPA 包含 Objective-C/Swift 运行时元数据、系统私有/公有框架（UIKit/Foundation 等）、动态派发、闭包/Block、异常处理、加密/混淆段及大量运行时环境依赖；静态反编译与单模块编译通过绝不意味着可等价替代原版 IPA 或完整恢复原始业务逻辑。

### 3.2 有界验证绝不等于全局等价
- **有界行为差分（Bounded Differential Verification）**：仅证明原二进制与重建二进制在用户显式提供的有限输入样本（最多 16 组 CLI 参数/环境/文件规格）上输出一致；测试集之外的输入、边界条件和副作用均处于 `Unresolved` 状态。
- **Engine 5 CEGIS**：仅在用户声明的有限整数域（最多 256 个输入点）内验证候选纯函数与参考 CLI 输出一致，不构成全局语义等价证明。
- **Engine 4 约束求解（Ghidra-Z3）**：仅支持从 Ghidra 伪代码提取的有界整数算术与位运算分支谓词（1–64 位有符号/无符号 `QF_BV`），不支持任意函数调用、堆内存别名或全程序符号执行。
- **Engine 3 动态切片 & Frida/P-code 关联**：原生 Frida 切片仅支持单函数直链（无分支）寄存器与栈/镜像内 1/2/4/8 字节内存依赖；P-code 仿真使用 64 KiB 合成栈与最大深度 8 的镜像内调用；两者关联仅为具体输入下的有界一致性证据。
- **Engine 1 主动自动机学习**：仅覆盖配置的有界等价深度（bounded depth），不提供 GUI Oracle 或全状态空间完备证明。

### 3.3 证据分级（Evidence Level Separation）
Unbin 严格区分四类证据，并在 SQLite、UI 与离线 ZIP 报告中保持可追溯性：
- **`Observed`**：直接观测到的原始运行轨迹、输入输出或文件字节事实。
- **`Derived`**：由静态分析、Ghidra 反编译、编译构建、约束求解或状态学习确定性推导的结论。
- **`Verified`**：在明确声明的有限域/有限样本/具体输入上通过交叉验证的结果（始终附带验证范围说明）。
- **`Inferred`**：由本地或远端 AI 模型生成的语义推断（永不自动提升为 `Verified`，且不反向污染确定性上下文）。

## 4. 用户安全、隐私与授权须知

1. **绝不静默执行目标程序**：导入的 IPA 与 Mach-O 默认仅执行只读静态解析，拷贝至 `~/Library/Application Support/unbin/Projects/` 后绝不自动运行。
2. **无 OS 沙箱声明**：对本地 macOS ARM64 Mach-O 执行有界差分、CEGIS、Frida 或自动机学习时，目标程序在用户进程权限下运行，**不具备操作系统级沙箱隔离**。每次运行均需用户一次性显式确认，且授权不可跨次复用。
3. **模型调用与数据外发隔离**：
   - 默认信任边界为本机回环地址（Loopback）；本地自动推理需用户主动开启开关。
   - 远端模型 API 调用采用 Fail-Closed 拦截，每次发送函数伪代码与证据前必须经过用户显式确认；凭据存储于 macOS Keychain，不写入工程数据库或导出 ZIP。
   - 导出 ZIP 默认排除原始 IPA 与可执行二进制，仅包含研究证据与 SHA-256 清单。
4. **合法授权使用**：用户仅应对自身拥有合法权限或明确授权的软件样本使用 Unbin。本工具不提供绕过 DRM、破解 FairPlay 加密或越权调试受保护系统的功能。
5. **分发、签名、许可证与可复现构建状态**：v0.1 社区构建采用免费本地 Ad Hoc 签名（`codesign --sign -`），**未经 Apple Developer ID 签名或 Apple 公证（Notarization）**，并以离线 ZIP 形式供维护者手动分发（不自动上传 GitHub，不要求任何账号或密码）。下载用户首次启动时可能触发 macOS Gatekeeper 提示，需通过 **系统设置 → 隐私与安全性 → 仍要打开** 自行允许，详见 [Install.md](Install.md)。本项目自身源码与内置脚本采用 **Apache License 2.0（`Apache-2.0`）**（详见根目录 `LICENSE` 与 `NOTICE` 及应用包 `Contents/Resources/` 随附副本）；Ghidra、OpenJDK 25、Z3、Frida、Xcode Command Line Tools 与 Codex CLI 等外部宿主机工具不随应用打包，各自仍遵循其上游许可证（见 [DependencyLicenses.md](DependencyLicenses.md) 与 [ThirdPartyNotices.md](ThirdPartyNotices.md)）。`Info.plist` 如实记录 `RevoBuildCommit`、`RevoBuildDirty` 与 `RevoSourceFingerprint`：当工作树存在未提交改动（`RevoBuildDirty=true`）时，构建产物**不构成基于干净提交（clean commit）的可复现发布构建**，需使用干净提交树（可参考 `scripts/prepare_clean_release_branch.sh` 导出干净历史分支，而不触碰本地脏工作树）重新构建后方可记录 `RevoBuildDirty=false`。
