# macOS ARM64 离线安装、未公证 Gatekeeper 说明与升级路径

本文档适用于 **Unbin / Revo Reverse v0.1** 的离线 macOS Apple Silicon（ARM64）免费 Ad Hoc 签名构建（无 Apple Developer ID 证书、无 Apple 公证、无需任何账号登录）。

## 1. 构建与校验离线安装包

从本仓库离线构建并打包 Ad Hoc 签名成品：

```sh
./scripts/build-app.sh
./scripts/package-adhoc-zip.sh
```

`dist/unbin.app/Contents/Resources/Documentation/` 内置随包签名的 `Install.md`、`ReleaseScopeAndBoundaries.md`、`DependencyLicenses.md`、`ThirdPartyNotices.md`、`AIProviders.md` 与 `ProjectLicenseOptions.md`。GUI 导入支持 iOS `.ipa`、macOS Mach-O、包含有效 `Contents/MacOS` Mach-O 的 macOS `.app` 应用包，以及有效 PE/COFF（`.exe`/`.dll`/`.sys`）与 ELF 二进制的只读静态分析（严禁本地执行）；CLI/MCP 另支持 `.apk`/`.dex`、`.asar`、`.jar`/`.class`、`.NET/CIL`、`.wasm`、`.pyc`、Unity IL2CPP（`global-metadata.dat`）、原始固件镜像（`.dtb`/`.fdt`/`.uimage`/`.squashfs`）与 Flutter/Dart AOT 快照（`.snapshot`）等只读静态解析（详见 [ReleaseScopeAndBoundaries.md](ReleaseScopeAndBoundaries.md)）。

> **可复现构建说明**：`dist/unbin.app/Contents/Info.plist` 会如实写入 `RevoBuildCommit`、`RevoBuildDirty` 与 `RevoSourceFingerprint`。若构建时 Git 工作树存在未提交改动（`RevoBuildDirty=true`、`RevoBuildCommit=<sha>-dirty`），该产物**不视为 clean-commit 可复现构建**，需由维护者在干净提交树上执行正式构建。

验证成品完整性与 Ad Hoc 签名（下载离线 ZIP 后亦可执行相同校验）：

```sh
(cd dist && shasum -a 256 -c Unbin-0.1.0-arm64-adhoc.zip.sha256)
codesign --verify --deep --strict --verbose=2 dist/unbin.app
codesign -dv --verbose=2 dist/unbin.app 2>&1 | grep -E "Identifier=|Signature=|Authority="
```

预期结果：`codesign --verify --deep --strict` 返回退出码 `0`，且签名信息显示 `Identifier=com.revo.reverse` 与 `Signature=adhoc`。

## 2. 安装与未公证 Gatekeeper 首次启动说明

1. 解压离线 ZIP 并将 `unbin.app` 拖入 `/Applications` 或 `~/Applications`。
2. **未公证（Unnotarized）Gatekeeper 提示说明**：
   - 本版本采用免费本地 Ad Hoc 签名（`codesign --sign -`），**未经 Apple Developer ID 签名或 Apple 公证（Notarization）**。
   - 若用户通过浏览器从 GitHub 等渠道下载 ZIP，macOS Gatekeeper 在首次打开时可能提示“无法验证开发者”或“已阻止打开”。
   - **推荐允许方式（无需关闭系统 Gatekeeper）**：
     1. 尝试打开 `unbin.app`，在弹窗中点击“完成/取消”。
     2. 打开 **系统设置 → 隐私与安全性（Privacy & Security）**，在底部安全提示中找到 `unbin.app`，点击 **仍要打开（Open Anyway）** 并按系统提示确认。
   - 请**不要**执行 `spctl --master-disable` 等全局关闭 Gatekeeper 的命令，也不要修改系统 TCC 数据库。

## 3. 外部离线依赖安装（非内置）

`unbin.app` 仅链接 macOS 系统框架与系统 SQLite，**不内置**任何第三方二进制，也不会在后台静默下载依赖。按需在本地安装以下外部工具：

| 依赖 | 用途 | 官方下载 / Homebrew 安装 | 许可证 |
|---|---|---|---|
| **Xcode Command Line Tools** | `clang` / `make` / `otool` / `nm` / `lipo` / `unzip` | `xcode-select --install` | Apple Toolchain Terms |
| **Ghidra 12.2** | ARM64 静态反编译、调用图与 P-code 仿真 | `brew install ghidra` 或 [GitHub Releases](https://github.com/NationalSecurityAgency/ghidra/releases) | Apache-2.0 |
| **OpenJDK 25** | Ghidra 运行时（`JAVA_HOME`） | `brew install openjdk@25` 或 [jdk.java.net](https://jdk.java.net/25/) | GPL-2.0-only + Classpath Exception 2.0 |
| **Z3 5.3.3** | Engine 4 有界 `QF_BV` 约束求解 | `brew install z3` 或 [GitHub Releases](https://github.com/Z3Prover/z3/releases) | MIT |
| **CMake 4.4.3**（可选） | 独立 C 工程 CMake 构建验证 | `brew install cmake` 或 [cmake.org](https://cmake.org/download/) | BSD-3-Clause |
| **Frida**（可选，非必选） | 仅限显式授权的本地 macOS ARM64 样本追踪 | `pip install frida`（独立虚拟环境） | wxWindows Library Licence 3.1 |

所有第三方依赖的完整核对记录见 [DependencyLicenses.md](DependencyLicenses.md) 与 [ThirdPartyNotices.md](ThirdPartyNotices.md)。

## 4. 隐私与本地数据存储

- **默认完全离线**：不收集遥测、崩溃上报或使用统计；导入的二进制与 IPA 仅复制到 `~/Library/Application Support/unbin/Projects/` 做只读静态分析，绝不自动执行。
- **AI 模型隔离**：默认仅允许本机回环地址（Loopback）；远端模型 API 调用采用 Fail-Closed 拦截，必须经用户逐次显式确认后才可外发。API 凭据仅存于 macOS Keychain，绝不写入 SQLite 或导出 ZIP。详见 [AIProviders.md](AIProviders.md)。
- **离线导出 ZIP**：默认排除原始 IPA 与可执行二进制，仅包含研究证据、源码产物与 SHA-256 清单。

## 5. 升级、回滚与卸载路径

- **升级**：
  1. 退出正在运行的 `unbin.app`（确保 SQLite WAL 事务正常落盘）。
  2. （推荐）备份数据目录：`cp -R ~/Library/Application\ Support/unbin ~/Desktop/unbin-backup-$(date +%Y%m%d)`。
  3. 用新版 `unbin.app` 替换 `/Applications/unbin.app`（或 `~/Applications/unbin.app`）。
  4. 既有工程、SQLite 数据库与研究证据保留在 `~/Library/Application Support/unbin/`，API 凭据保留在 macOS Keychain 中，无需重新导入或重新登录。
- **回滚**：退出应用，将旧版 `unbin.app` 放回 `/Applications`，必要时恢复上述备份目录。
- **卸载**：将 `unbin.app` 移至废纸篓；如需清除全部本地工程与缓存，删除 `~/Library/Application Support/unbin`（以及可选偏好文件 `~/Library/Preferences/com.revo.reverse.plist`）；如需清除已保存的 AI API 凭据，可在“钥匙串访问”中删除服务名为 `com.unbin.reverse.model` 的通用密码条目。
