# PQ-VEIL

**P**ost-**Q**uantum **V**erifiable **E**diting for **I**mage **L**ocal-regions  
面向图像局部编辑的后量子区域授权与可验证编辑系统原型与实验框架。

> **当前进度**：阶段一（后量子区域授权）已封板 `v1.0-phase1`；阶段二（**HierFold-PQ** 端到端 128-bit 后量子格基折叠与同环零知识 Decider + 5 组受控消融与跨范式实验）已完成核心引擎、全部实验与论文级报告，准备接入 Web 平台（M2.6）。

---

## 核心文档与成果导航

| 文档 / 成果 | 路径 | 说明 |
| :--- | :--- | :--- |
| **阶段二论文式技术与实验报告** | [docs/PHASE2_TECHNICAL_REPORT.md](docs/PHASE2_TECHNICAL_REPORT.md) | **HierFold-PQ** 4 项数学创新、两轮实测优化记录、5 组 128-bit 消融与跨范式对比（含 4 张内嵌 SVG 图） |
| **阶段二协议与电路规范** | [docs/SPEC_PHASE2.md](docs/SPEC_PHASE2.md) | Goldilocks/`Rp64_256` 树哈希、DFS 状态机、三大整数算子约束与 CE-1..CE-7 安全反例矩阵 |
| **阶段一论文式技术与实验报告** | [docs/PHASE1_TECHNICAL_REPORT.md](docs/PHASE1_TECHNICAL_REPORT.md) | 完整论文体例：方案数学设计、同类工作对比、理论安全与复杂度分析、5 组严格 128-bit 实验结果与内嵌图表 |
| **阶段一协议与数据结构规范** | [docs/SPEC_PHASE1.md](docs/SPEC_PHASE1.md) | 四方角色、四叉树路径与边界掩码、双根计算公式、四字段事务绑定与 8 类安全反例定义 |
| **开发日志与架构决策 (ADR)** | [docs/DEVLOG.md](docs/DEVLOG.md) | 跨设备 / 跨会话同步进度的入口日志与关键架构决策记录 |
| **实验数据汇总与原始 CSV** | [bench/results/PHASE1_BENCHMARK_REPORT.md](bench/results/PHASE1_BENCHMARK_REPORT.md) | Apple M2 实测汇总表及 5 份原始数据（`bench/results/exp1..exp5.csv`） |
| **论文矢量实验图 (SVG)** | `bench/results/figures/` | [图1 空间复杂度](bench/results/figures/fig1_exp2_shape_complexity.svg) · [图2 分辨率×叶块权衡](bench/results/figures/fig2_exp3_blocksize_tradeoff.svg) · [图3 50次连续编辑](bench/results/figures/fig3_exp4_consecutive_edits.svg) · [图4 128-bit 基线对照](bench/results/figures/fig4_exp5_baseline_comparison.svg) |

---

## 仓库目录结构

```text
PQ-VEIL/
├── Cargo.toml                            # Rust Workspace 根配置
├── docs/
│   ├── DEVLOG.md                         # 开发日志与 ADR（续作/换环境必读）
│   ├── SPEC_PHASE1.md                    # 研究内容一协议与数据结构规范
│   └── PHASE1_TECHNICAL_REPORT.md        # 阶段一完整论文式技术与实验报告（含图）
├── core/
│   └── pq-veil-core/                     # 核心后量子协议与四叉树双根引擎（Rust）
│       ├── src/                          # layout / image / ops / tree / sig / identity / lch / auth_tree / protocol
│       └── tests/protocol_security.rs    # 端到端多编辑者连续编辑与安全反例集成测试
├── web/
│   ├── pq-veil-server/                   # Axum Web 后端（身份分发/授权/净化/验证，预留 ZKP 接口）
│   └── frontend/                         # 原生 HTML/CSS/JS 科研控制台（四叉树拖拽框选与反例注入）
├── bench/
│   ├── pq-veil-bench/                    # 严格 ≥128-bit 控制变量 5 组基准测试（含 B1/B2/B3 基线）
│   └── results/                          # 实验原始 CSV、环境信息、汇总报告与 figures/*.svg
├── scripts/
│   └── plot_phase1.py                    # 零依赖 Python 矢量 SVG 图表生成脚本
└── .agents/skills/code-review/           # 项目级代码审查 Skill
```

---

## 快速运行命令

```bash
# 1. 运行核心库全部单元与安全反例集成测试（13 项测试）
cargo test -p pq-veil-core

# 2. 启动本地 Web 交互式实验平台（默认 http://127.0.0.1:8080）
cargo run --release -p pq-veil-server

# 3. 复现阶段一全部 5 组严格 128-bit 定量对照实验
cargo run --release -p pq-veil-bench

# 4. 由实验 CSV 重新生成 4 张矢量 SVG 图表
python3 scripts/plot_phase1.py
```
