# Unbin Supervisor（72 小时级无人值守开发监督器）

独立于 Unbin 业务代码的 Python 3 标准库外部监督进程，用于管理 Antigravity CLI（`agy`）与 Ralph Wiggum 3.0.0 的长期自主开发。

## 核心能力
- **信号安全**：通过 `ralph-safe-adapter.sh` 兼容 Ralph 3.0.0，收到 `SIGINT`/`SIGTERM`/`SIGHUP` 时保留 `.ralph/state.env` 与 `.ralph/fix_plan.md`，不丢失任务状态；绝不传入不受支持的 `--mode auto`。
- **互斥与防双实例**：`fcntl.flock` + PID 进程身份交叉校验 + `.ralph/cli.pid` 检查，禁止同时运行两个修改工程的 Agent。
- **结构化故障分类与退避**：区分正常完成、轮次切换、开发测试失败、网络暂时异常（指数退避+抖动）、额度受限（优先 `Retry-After` / 渐进冷却，禁止高频探测）、身份验证失败（`ACTION_REQUIRED`）、配置错误（`CONFIG_ERROR`）与进程崩溃。
- **停滞检测**：综合 `.ralph/fix_plan.md`、`git status`/`git diff --stat` 与测试结果指纹，连续多轮无真实进展时进入 `STALLED` 并暂停。
- **原子持久化与日志轮转**：状态写入 `temp + fsync + os.replace`，损坏自动备份降级；日志自动轮转并脱敏密钥/Token。

## 常用命令
```bash
# 环境只读体检（不启动任务）
./scripts/agent-supervisor/unbin-supervisor doctor

# 运行全部 20+ 项自动化测试与 72 小时加速模拟
./scripts/agent-supervisor/unbin-supervisor test

# 启动 / 查看状态 / 查看日志 / 暂停 / 恢复 / 停止
./scripts/agent-supervisor/unbin-supervisor start --caffeinate
./scripts/agent-supervisor/unbin-supervisor status
./scripts/agent-supervisor/unbin-supervisor logs -n 50
./scripts/agent-supervisor/unbin-supervisor pause
./scripts/agent-supervisor/unbin-supervisor resume
./scripts/agent-supervisor/unbin-supervisor stop

# 可选：用户级 launchd 服务（默认 RunAtLoad=false，不开启开机自启）
./scripts/agent-supervisor/unbin-supervisor install-service
./scripts/agent-supervisor/unbin-supervisor uninstall-service
```
