# PQ-VEIL

**P**ost-**Q**uantum **V**erifiable **E**diting for **I**mage **L**ocal-regions  
面向图像局部编辑的后量子区域授权与可验证编辑系统原型与实验框架。

> **当前进度**：
> - **阶段一（研究内容一，`v1.0-phase1`）**：已完成基于 `ML-DSA-65` + `Module-SIS Tagged MP12-LCH` + 四叉树双根的后量子区域授权引擎、Web 平台原型 v1、5 组严格 ≥128-bit 对照实验与论文级报告；
> - **阶段二（研究内容二，`v2.1-phase2`）**：已提出并实现 **HierFold-PQ**（全链路 ≥128-bit 后量子安全：Goldilocks 环 $\kappa=8, n_{\text{eff}}=2048, \tau=24$，BHND 双轨延迟分解 + 四叉树 4-to-1 分层折叠 + LogUp 邻域单次注入 + 常数 1 轮 $\sqrt{m}$ 同环零知识 Decider + 2-parallel 度 4 多线性 Sumcheck），已完成 Web 端到端集成、7 组实测实验（含 `1024×1024` 百万像素大图及 PhotoProof / ZK-IMG / VIMz / Winterfell 第三方官方库同机实测）与论文级报告；
> - **阶段三（研究内容三，`v3.0-phase3`）**：已完成可信子树缓存增量验证引擎（`TrustedVerifyCache` / `VerifyMode::CachedIncremental`）、用户友好型全流程引导式 Web 控制台 v3.0（一键初始化演示、HierFold-PQ ZKP 开关与指标卡、Full vs. 增量加速对比条、6 类攻击一键模拟）、以及跨分辨率与 10 步连续混合编辑端到端评测报告（`1024×1024` 单步最高 **12.18×**、10 步累计 **9.10×** 加速）。

---

## 核心文档与成果导航

| 文档 / 成果 | 路径 | 说明 |
| :--- | :--- | :--- |
| **阶段三系统集成与增量验证报告（v3.0）** | [docs/PHASE3_SYSTEM_REPORT.md](docs/PHASE3_SYSTEM_REPORT.md) | 可信子树缓存增量验证设计、跨分辨率与 10 步连续混合编辑端到端实测（最高 **12.18×** 加速）、用户友好型 Web v3.0 说明 |
| **阶段三实验数据与矢量图（2 份 CSV + 2 张 SVG）** | `bench/results/phase3/` | [图1 分辨率与面积加速](bench/results/phase3/figures/fig_p3_1_resolution_speedup.svg) · [图2 10步连续编辑曲线](bench/results/phase3/figures/fig_p3_2_consecutive_10edits.svg) |
| **阶段二论文式技术与实验报告（v2.1 加固版）** | [docs/PHASE2_TECHNICAL_REPORT.md](docs/PHASE2_TECHNICAL_REPORT.md) | **HierFold-PQ** 4 项数学创新、3 大约束电路化与 Sumcheck、128-bit 提取范数证明、7 组实测（含 `1024×1024` 与第三方官方库对比） |
| **阶段二协议与电路规范** | [docs/SPEC_PHASE2.md](docs/SPEC_PHASE2.md) | Goldilocks/`Rp64_256` 树哈希、DFS 状态机、三大整数算子约束与 CE-1..CE-7 安全反例矩阵 |
| **阶段二实验数据（7 份 CSV）** | `bench/results/phase2/` | `exp_p2_1..7.csv`（单变量消融、面积扩展、LogUp 半径、形状 4 组、环微基准、`1024×1024` 高清图、5 大第三方库实测） |
| **阶段二矢量实验图（7 张 SVG）** | `bench/results/phase2/figures/` | [图1 消融](bench/results/phase2/figures/fig_p2_1_hierfold_ablation.svg) · [图2 面积与跨范式](bench/results/phase2/figures/fig_p2_2_area_scaling.svg) · [图3 LogUp 半径](bench/results/phase2/figures/fig_p2_3_halo_radius.svg) · [图4 形状4组](bench/results/phase2/figures/fig_p2_4_shape_4group.svg) · [图5 1024×1024](bench/results/phase2/figures/fig_p2_5_1024_hd_ablation.svg) · [图6 后量子对比](bench/results/phase2/figures/fig_p2_6_mainstream_comparison.svg) · [图7 第三方库实测](bench/results/phase2/figures/fig_p2_7_real_external_libraries.svg) |
| **阶段一论文式技术与实验报告** | [docs/PHASE1_TECHNICAL_REPORT.md](docs/PHASE1_TECHNICAL_REPORT.md) | 研究内容一完整论文体例、Module-SIS PQ-128 方案设计、5 组定量实验与内嵌图表 |
| **阶段一协议与数据结构规范** | [docs/SPEC_PHASE1.md](docs/SPEC_PHASE1.md) | 四方角色、四叉树路径与边界掩码、双根计算公式、四字段事务绑定与 8 类安全反例定义 |
| **阶段一实验汇总与图表** | [bench/results/PHASE1_BENCHMARK_REPORT.md](bench/results/PHASE1_BENCHMARK_REPORT.md) | 5 份原始 CSV（`exp1..exp5.csv`）与 4 张矢量图（`bench/results/figures/fig1..4.svg`） |
| **开发日志与架构决策 (ADR)** | [docs/DEVLOG.md](docs/DEVLOG.md) | 跨设备 / 跨会话同步进度的入口日志与全部架构决策记录（`ADR-001`–`ADR-007`） |

---

## 仓库目录结构

```text
PQ-VEIL/
├── Cargo.toml                            # Rust Workspace 根配置
├── docs/
│   ├── DEVLOG.md                         # 开发日志与 ADR
│   ├── SPEC_PHASE1.md                    # 阶段一协议与数据结构规范
│   ├── PHASE1_TECHNICAL_REPORT.md        # 阶段一完整论文式技术与实验报告
│   ├── SPEC_PHASE2.md                    # 阶段二协议与电路规范
│   └── PHASE2_TECHNICAL_REPORT.md        # 阶段二完整论文式技术与实验报告（v2.1 加固版）
├── core/
│   ├── pq-veil-core/                     # 阶段一核心：ML-DSA-65、Module-SIS LCH、四叉树双根协议
│   │   ├── src/                          # layout / image / ops / tree / sig / identity / lch / mlch / auth_tree / protocol
│   │   └── tests/protocol_security.rs    # 多编辑者连续编辑与安全反例集成测试
│   └── pq-veil-zk/                       # 阶段二核心：HierFold-PQ 128-bit 格基折叠 & Winterfell STARK 对照
│       └── src/
│           ├── rp_hash.rs                # Goldilocks Rescue-Prime (Rp64_256) 4 叉内容树
│           ├── state_machine.rs          # 无原图后序 DFS 联合树参照状态机（覆盖 CE-1..CE-6）
│           ├── hierfold/                 # HierFold-PQ：ring(NTT) / sumcheck(2-parallel deg-4) / folding / decider(sqrt(m))
│           └── stark/                    # Winterfell 0.13.1 透明哈希型 PQ-128 STARK 对照（G1–G4）
├── web/
│   ├── pq-veil-server/                   # Axum Web 后端（已集成阶段一授权与阶段二 HierFold-PQ 零知识验证）
│   └── frontend/                         # 原生 HTML/CSS/JS 科研控制台（四叉树框选与 6 类反例注入）
├── bench/
│   ├── pq-veil-bench/src/
│   │   ├── main.rs                       # 阶段一 5 组 128-bit 基准测试（B1/B2/B3 vs PQ-VEIL）
│   │   ├── phase2_bench.rs               # 阶段二 6 组消融与 1024x1024 高清大图基准
│   │   └── external_baselines_bench.rs   # 5 大真实第三方开源库同机实测（ark-groth16 / halo2 / nova-snark / winterfell / HierFold-PQ）
│   └── results/                          # 阶段一与阶段二全部原始 CSV、环境信息与矢量 SVG 图表
└── scripts/
    ├── plot_phase1.py                    # 阶段一零依赖 Python SVG 绘图脚本
    └── plot_phase2.py                    # 阶段二零依赖 Python SVG 绘图脚本（生成图 1–7）
```

---

## 快速复现命令

```bash
# 1. 运行全工作区单元测试与安全反例集成测试（24 项测试，0 警告）
cargo test --workspace --release

# 2. 启动本地 Web 交互式认证、零知识验证与增量加速平台（默认 http://127.0.0.1:8080）
cargo run --release -p pq-veil-server

# 3. 复现阶段一全部 5 组 128-bit 基准测试 & 生成图 1–4
cargo run --release -p pq-veil-bench --bin pq-veil-bench
python3 scripts/plot_phase1.py

# 4. 复现阶段二全部 6 组消融（含 1024x1024）+ 5 大第三方主流库同机实测 & 生成图 1–7
cargo run --release -p pq-veil-bench --bin phase2-bench
cargo run --release -p pq-veil-bench --bin external-baselines-bench
python3 scripts/plot_phase2.py

# 5. 复现阶段三可信缓存增量验证跨分辨率与 10 步连续编辑端到端实测 & 生成阶段三矢量图
cargo run --release -p pq-veil-bench --bin phase3-bench
python3 scripts/plot_phase3.py
python3 scripts/plot_phase2.py
```
