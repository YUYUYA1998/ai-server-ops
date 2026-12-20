# ai-server-ops

**AI-first, zero-dependency Linux server operations trio (Python 3.12 stdlib only).**

面向 AI Agent 与独立开发者/小团队的极简服务器稳定运维三件套：**零第三方依赖、零 `sudo` 只读巡检、0-Token 预检唤醒、防漂移服务器地图、按批隔离原子发版与秒级回退。**

## 为什么不用重型运维面板，也不写“大怪兽”脚本？

1. **不装重型 Web 面板**：面板常驻高权限守护进程、额外暴露公网管理端口、侵入系统目录与服务托管方式，既扩大攻击面又让服务器难以审计。
2. **不写动辄几千行的大怪兽胶水脚本**：运维最怕“脚本比业务还复杂”。`ai-server-ops` 把日常运维拆成 **3 个职责正交、可独立运行的单文件工具**，每个文件只依赖 Python 3.12 标准库，代码轻薄、逻辑透明、支持全离线单测。
3. **专为 AI Agent 省 Token 设计**：`--precheck` 遵循统一的 0-Token 退出码契约（静默退 `1` 且标准输出零输出；真异常/升级/恢复/漂移才退 `0` 并输出单行脱敏 JSON 及无英文纯中文 `plain_summary`），平时定时巡检不消耗任何 LLM Token。

## 三件套总览与执行环境

| 工具 | 执行位置 | 核心能力 | 关键安全护栏 |
| --- | --- | --- | --- |
| `src/cloud_watchdog.py` | 控制机（Windows/macOS/Linux） | **外网防抖哨兵 + 零 `sudo` 内部深度体检** | 二次复测防抖（单次抖动标 `flapped` 不误报）；去重/冷却/升级破冷却/全面恢复闭环；双机死人开关（`--peer-summary`）；30 天磁盘线性预测 `disk_eta_days`（跨度 `< 24h` 或无增长诚实返回 `null`）；`failed` / `auto-restart` 僵尸服务识别；含纯中文 `plain_summary` 与全量强脱敏（含压缩/完整 IPv6） |
| `src/server_map.py` | 控制机（Windows/macOS/Linux） | **《一页纸服务器地图》+ 声明式防漂移 Diff** | 纯只读 SSH 采集服务、监听范围（仅 `loopback`/`private`/`public` 与短进程名，不记裸 IP 或命令行）、域名路由与配置 SHA-256；对照 `expected.json` 精准报 4 类漂移（未登记/越界端口、核心服务缺失、未登记/僵尸服务、配置指纹变化） |
| `src/release_kit.py` | **目标 Linux 服务端** | **极简声明式原子发版与按批隔离秒回退** | 约 15 行 `deploy.json`；停服前完成全部前置校验；每批独立 `before-release-<batch_id>` 槽支持连续多批无碰撞发布；先停服冷备并做逐件 SHA-256 + SQLite `PRAGMA quick_check`；失败自动回退当批基线，**绝不覆盖业务数据库**；`verify` 严格校验当批程序与代理哈希一致性 |

## 3 分钟上手（完整可执行示例与配置文件路径）

### 环境要求与配置文件准备
- Python 3.12+（零 `pip install`）
- 内部体检与地图采集需控制机已配置免密 `~/.ssh/config` 主机别名（禁止直接传入裸 IP）
- 仓库内置 3 份模板位于 `examples/`，使用前复制到本地工作目录并填入你的实际域名/路径：
  - `examples/targets.example.json` → `./configs/targets.json`（外网监控目标清单）
  - `examples/expected.example.json` → `./configs/expected.json`（服务器基线声明）
  - `examples/deploy.example.json` → Linux 服务端 `/etc/ops/deploy.json`（发版配置声明）

### 1. 运行外网防抖哨兵（控制机 0-Token 预检）

```bash
mkdir -p ./configs ./state
cp examples/targets.example.json ./configs/targets.json

# 首次可用 --read-only 零写盘干跑，确认输出后去掉 --read-only 启用状态机
python3 -B src/cloud_watchdog.py \
  --mode external \
  --targets ./configs/targets.json \
  --state-file ./state/watchdog-state.json \
  --summary-out ./state/health-summary.json \
  --retry-delay 10 \
  --cooldown-minutes 120 \
  --precheck
```

退出码约定：
- `1`：一切正常、单次抖动已恢复或仍在冷却期（标准输出零输出，0-Token 静默）
- `0`：有新确认 `orange`/`red`、等级升级或全面 `recovered` 闭环（标准输出单行脱敏 JSON，含无英文 `plain_summary`）
- `2`：参数错误、配置损坏或检测到符号链接

### 2. 零 `sudo` 只读主机内部体检（控制机执行）

```bash
python3 -B src/cloud_watchdog.py \
  --mode internal \
  --ssh-host prod-web \
  --core-service nginx.service \
  --state-file ./state/watchdog-state.json \
  --precheck
```

### 3. 生成《一页纸服务器地图》与防漂移比对（控制机执行）

```bash
cp examples/expected.example.json ./configs/expected.json

# 纯只读采集并输出 actual.json + server-map.md
python3 -B src/server_map.py \
  --collect \
  --ssh-host prod-web \
  --out-actual ./state/actual.json \
  --out-md ./state/server-map.md \
  --expected ./configs/expected.json

# 对照声明式基线 expected.json 比对 4 类漂移（常规：0一致/2漂移；--precheck：1一致/0漂移）
python3 -B src/server_map.py \
  --diff \
  --expected ./configs/expected.json \
  --actual ./state/actual.json \
  --precheck
```

### 4. 标准化原子发版与故障回退（在目标 Linux 服务端执行）

> 请将 `src/release_kit.py` 部署到目标 Linux 服务端（例如 `/opt/ops/release_kit.py`），并将 `examples/deploy.example.json` 复制修改为 `/etc/ops/deploy.json`。

**正常发版与验收流程（请按顺序执行，切勿在验收通过后继续执行 `rollback`）：**

```bash
python3 -B /opt/ops/release_kit.py validate --config /etc/ops/deploy.json
python3 -B /opt/ops/release_kit.py prepare  --config /etc/ops/deploy.json
python3 -B /opt/ops/release_kit.py apply    --config /etc/ops/deploy.json
python3 -B /opt/ops/release_kit.py verify   --config /etc/ops/deploy.json
```

**仅在故障、验收失败或未切换前取消本次发布时执行的回退流程：**

```bash
# 幂等回退至当批切换前基线（绝不覆盖数据目录与 SQLite 数据库），随后 verify 确认一致态
python3 -B /opt/ops/release_kit.py rollback --config /etc/ops/deploy.json
python3 -B /opt/ops/release_kit.py verify   --config /etc/ops/deploy.json
```

## AI Agent Skill 接入

仓库内置通用 Agent Skill：`skill/ai-server-ops/SKILL.md`。将其复制到你的 Agent 技能目录，Agent 即可按固定退出码契约、零 `sudo` 边界与发版/回退分离流程安全调度三件套。

## 运行全离线单元测试

```bash
python3 -I -B -S -X utf8 -W error -m unittest discover -s tests -p test_ai_server_ops.py -v
```

所有单测通过依赖注入与临时目录完成，不联网、不连 SSH、不触碰生产环境，并内置全树自动化隐私泄漏自检。

## License

MIT License — see [LICENSE](LICENSE).
