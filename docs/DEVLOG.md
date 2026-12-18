# PQ-VEIL 开发日志 (DEVLOG)

> **给后续协作者 / AI Agent 的说明**：  
> 本文件用于记录 PQ-VEIL 的架构决策、当前进度与下一步计划。在开始任何新任务前，请先阅读本文件与 `docs/SPEC_PHASE1.md`。每次完成一个有意义的里程碑后，请在底部追加日志并更新“当前状态”。

---

## 一、当前状态总览

- **当前阶段**：**全三阶段（Phase 1 + Phase 2 HierFold-PQ + Phase 3 可信缓存增量验证与用户友好型 Web 平台 v3.0）全部完成并正式封板（Tag: `v3.0-phase3`）！**
- **最新进度**：
  - 阶段一（`v1.0-phase1`）：后量子区域授权（`ML-DSA-65 + Module-SIS Tagged MP12-LCH` + 四叉树双根）+ 5 组 128-bit 基准实验与报告；
  - 阶段二（`v2.1-phase2`）：`HierFold-PQ` 128-bit 后量子格基零知识折叠（BHND 双轨延迟分解 + 四叉树 4-to-1 折叠 + LogUp 同态 Halo + 常数 1 轮 2D Ajtai Decider + 2-parallel 度 4 多线性 Sumcheck）+ 7 组实测（含 `1024×1024` 与 4 大第三方开源 ZK 库同机对比）；
  - 阶段三（`v3.0-phase3`）：实现 `TrustedVerifyCache`（`core/pq-veil-core/src/cache.rs`）与 `VerifyMode::CachedIncremental` 增量验证引擎、用户友好型四步引导式 Web 控制台 v3.0（一键初始化演示、Full vs. 增量加速对比条、6 类攻击一键模拟），完成 `phase3-bench` 跨分辨率与 10 步连续编辑端到端实测（`1024×1024` 单步最高 **12.18×**、10 步累计 **9.10×** 加速）与报告 `docs/PHASE3_SYSTEM_REPORT.md`。

---

## 二、总体路线图（Roadmap）

### 阶段一：后量子图像区域授权（研究内容一）
- [x] **M1.1** 仓库初始化、开发日志与协议规范初稿（`docs/SPEC_PHASE1.md`）
- [x] **M1.2** 四叉树布局、像素级边界掩码、确定性整数参考算子与普通内容根 $R_{\text{content}}$
- [x] **M1.3** FIPS 204 ML-DSA 签名集成（身份分发 / 授权签发 / 编辑申请 / 净化回执）
- [x] **M1.4** 带上下文绑定的格基变色龙哈希（LCH）实现与多次适配稳定性验证
- [x] **M1.5** 稳定授权根 $R_{\text{auth}}$ 与双根协同协议闭环 + 安全反例自动化测试套件
- [x] **M1.6** 对照实验与消融测试（纯 ML-DSA、经典 CH、线性逐块授权、叶块尺寸/分辨率/连续适配，数据归档于 `bench/results/`）
- [x] **M1.7** Web 原型 v1（身份分发 + 可视化区域授权 + 离线编辑包上传验证与净化，预留 Phase 2 ZKP 与 Phase 3 增量验证接口）

### 阶段二：隐私保护编辑合法性证明（研究内容二）
- [x] **M2.1** 非折叠联合树关系基线（`Rp64_256` + 后序 DFS 状态机 + Winterfell PQ-128 STARK 对照）
- [x] **M2.2** 提出并实现 **HierFold-PQ** 128-bit 格基零知识折叠（BHND + 4-to-1 + LogUp + 常数 1 轮 2D Ajtai Decider + 2-parallel 度 4 Sumcheck）
- [x] **M2.3** 7 组完整消融实验（含 `1024×1024` 百万像素大图及 4 大真实第三方 ZK 库同机实测）与报告 `docs/PHASE2_TECHNICAL_REPORT.md`

### 阶段三：系统集成与端到端评测（研究内容三）
- [x] **M3.1** 可信子树缓存增量验证引擎 `TrustedVerifyCache`（`VerifyMode::CachedIncremental`）与 6 类安全反例等价性验证
- [x] **M3.2** 用户友好型 Web 控制台 v3.0（一键初始化演示、HierFold-PQ 指标卡、Full vs. 增量加速对比条、6 类攻击一键模拟）
- [x] **M3.3** `phase3-bench` 跨分辨率与 10 步连续混合编辑端到端实测、SVG 图表与报告 `docs/PHASE3_SYSTEM_REPORT.md`

---

## 三、关键架构决策记录 (ADR)

| 编号 | 日期 | 决策内容 | 原因 |
| :--- | :--- | :--- | :--- |
| ADR-001 | 2026-12-14 | 系统定名为 **PQ-VEIL**，采用“**核心引擎 (`core/`) + 离线编辑工具 (`cli/`) + Web 平台 (`web/`)**”三层架构 | 核心协议与密码学组件独立成库，论文实验、离线客户端与 Web 后端复用同一套代码，避免两套语义偏差。 |
| ADR-002 | 2026-12-14 | 先完成纯核心库协议闭环与测试，再封装 Web 平台交互 | 避免底层数据结构或密码参数调整导致前后端重复返工。 |
| ADR-003 | 2026-12-14 | 拟定核心层使用 Rust，图像处理与论文绘图辅助使用 Python | 与开题报告 5.2 节工具栈（Rust / arkworks / Nova / Spartan / Python / OpenCV / Pillow）保持一致，便于研究内容二无缝对接 ZK 生态。 |
| ADR-004 | 2026-12-15 | Web 平台采用 Rust `axum` 单二进制托管原生前端，API 统一 `/api/v1` + `schema_version: "1.0"`，预留 `ProofPayload::Phase2ZkProof` 与 `VerifyMode::CachedIncremental`（Fail-Closed） | 零 Node.js 依赖、一键可运行，且确保阶段二接入 ZKP 与阶段三接入缓存增量验证时完全向后兼容。 |
| ADR-005 | 2026-12-15 | 论文正式基准测试统一使用 ≥ 128-bit 后量子 SIS 参数 `LchParams::pq_128()`（$n=384, q=2^{22}, m=9216$），并与同四叉树壳子的 P-256 基线、同参数线性分块基线严格控制变量对比 | 避免拿轻量演示参数（$n=32/64$）与 128-bit 经典曲线做不公平性能对比，保证论文数据经得起格密码盲审检验。 |

---

## 四、开发日志条目

### 2026-12-14
- **完成内容**：
  - 确定系统名称为 `PQ-VEIL` 并建立 GitHub 仓库。
  - 创建 `.gitignore`、更新 `README.md`。
  - 建立 `docs/DEVLOG.md` 用于跨环境进度同步。
  - 起草 `docs/SPEC_PHASE1.md`（v0.1），明确四方角色、四叉树路径与掩码表示、双根计算规则、四字段事务绑定、离线提交包格式与安全反例清单。
  - 配置项目级 `.cargo/config.toml`（USTC 镜像），初始化 Rust Workspace 与 `core/pq-veil-core`。
  - 实现 `error.rs`、`hash.rs`、`layout.rs`、`image.rs`、`ops.rs`、`tree.rs`，并通过 4 项单元测试（路径往返、边界掩码/完整子树压缩、增量内容根更新对齐式(3)上界、越界像素写入反例拦截）。
  - 完成 M1.3：集成 `fips204 v0.4.6`（ML-DSA-65，NIST Level 3），实现 `sig.rs`（显式 FIPS 204 context 域分离）与 `identity.rs`（平台 CA 签发/注册模式与离线角色校验），6 项测试全过。
  - 集成 `code-review` Skill 至 `.agents/skills/code-review/` 并执行全量代码审查，修复全部 5 项问题（`update_leaves` 失败原子性、`BoundaryMask/RegionMask` 入口校验防 panic、`identity` 改为确定性二进制编码、`MlDsaSecretKey` Drop 内存清零、`Mosaic` 格子缓存），补充 3 项回归测试，目前共 9 项测试全过（0 警告）。
  - 完成 M1.4：纯 Rust 实现基于 MP12 标签格陷门（$\mathbf{A}_{\text{tag}} = [\bar{\mathbf{A}} \mid h_{\text{tag}}\mathbf{G} - \bar{\mathbf{A}}\mathbf{R}]$）的格基变色龙哈希 `lch.rs`，提供 `fast_test / standard / high_security` 三档参数与私钥 Drop 清零，通过 20 次连续适配稳定性与 4 类安全反例测试（共 11 项测试全过，0 警告）。
  - 完成 M1.5：实现稳定授权根 `auth_tree.rs` 与四方完整协议闭环 `protocol.rs`（多编辑者区域并集 + 像素级权限子集检查 + 操作参数上限 + 四字段事务绑定 + 三类验证判定），新增集成测试 `tests/protocol_security.rs` 覆盖多编辑者连续编辑与全部安全反例，13 项测试全部通过（0 警告）。
  - 执行第二轮 `code-review` 并修复 3 项发现（`LchParams::validate` 上限与溢出检查防 DoS、禁止空编辑区域与链内重复 `req_id`/`receipt_id` 重放、`policy_id` 完整覆盖高斯参数），补充对应安全回归断言，全部测试通过。

### 2026-12-15
- **完成内容**：
  - 完成 **M1.7**：实现 Web 平台原型 v1（`web/pq-veil-server` + `web/frontend/`），覆盖身份分发、四叉树拖拽框选授权、离线编辑打包与平台净化、验证者与 5 类安全反例注入，预留 Phase 2 ZKP（`ProofPayload::Phase2ZkProof`）与 Phase 3 增量验证（`VerifyMode::CachedIncremental`）接口；完成 Web 代码审查并修复 XSS 转义、空规则校验与未启用 ZKP 接口 Fail-Closed 拦截。
  - 性能优化：将 `lch.rs` 离散高斯采样由逐次 `OsRng` 系统调用优化为单次 `OsRng` 取 32B 熵驱动的用户态 ChaCha12 CSPRNG（`SignAuth` 提速 ~38×，`SanitizeEdit` 提速 ~23×）。
  - 完成 **M1.6（严格 128-bit 严谨版）**：
    - 在 `lch.rs` 新增正式 ≥ 128-bit 后量子 SIS 参数 `LchParams::pq_128()`（$n=384, k=22, m=9216, \beta=5884.85, 2\beta/q=0.00281, \delta_0 \approx 1.0038$）及紧凑二进制体积统计；
    - 重构 `bench/pq-veil-bench` 严格控制变量：B2（P-256 EC-CH）补齐完整四叉树双根与 ML-DSA 验签壳子，B3（一维线性分块）补齐完整实测消除所有 `0.000` 占位；
    - 跑完全部 5 组实验并归档原始 CSV 与汇总报告 `bench/results/PHASE1_BENCHMARK_REPORT.md`；
    - 编写零依赖纯 Python 绘图脚本 `scripts/plot_phase1.py`，生成 4 张论文出版级矢量 SVG 图表（`bench/results/figures/fig1..fig4.svg`）。
  - **Module-SIS 升级与阶段一正式封板 (`v1.0-phase1`)**：
    - 新增 `core/pq-veil-core/src/mlch.rs`（$R_q = \mathbb{Z}_{2^{22}}[X]/(X^{256}+1), d=2 \Rightarrow n_{\text{eff}}=512, \delta_0 \approx 1.0028, \text{pk}=69.0\text{ KB}, \text{KeyGen}=1.1\text{ ms}$）；
    - 将全套 5 组定量实验（含 B3 一维线性基线与 PQ-VEIL）全部统一至 `Module-SIS PQ-128` 严格单变量控制口径并重跑，刷新全部 4 张矢量图、`docs/PHASE1_TECHNICAL_REPORT.md` 与 `bench/results/PHASE1_BENCHMARK_REPORT.md`；
    - 全工作区 14 项单元与集成测试 0 警告通过，正式打标签 `v1.0-phase1` 封板归档。
- **下一步计划**：
  - 推进 **阶段二（研究内容二）— M2.2**：初始化 `core/pq-veil-zk`，引入 `winterfell 0.13.1`（Goldilocks + `Rp64_256` + FRI），实现纯 Rust 子树复用 + DFS 联合树状态机参照验证器（覆盖 `Redact` / `BoxBlur` / `Mosaic` 与 7 类安全反例）。

### 2026-12-15 (Phase 2 启动 — M2.1 ~ M2.4)
- **关键决策 (`ADR-006`)**：第二阶段采用**全栈后量子优先路线**——使用 `winterfell 0.13.1` 透明哈希型 STARK（Goldilocks 64-bit 域 + Rescue-Prime `Rp64_256` + BLAKE3/FRI，零椭圆曲线假设、零可信设置），并一次性覆盖 `Redact` / `BoxBlur` / `Mosaic` 三个确定性整数算子，通过固定窗口分段链式 STARK（Chunked STARK）实现证明者峰值内存恒定 $O(L_{\text{chunk}})$。
- **完成内容**：
  - 完成 **M2.1**：编写并冻结 `docs/SPEC_PHASE2.md`（Goldilocks/`Rp64_256` 树哈希、后序 DFS 双栈状态机、三大整数算子 AIR 约束、Chunked STARK 边界衔接规则、7 类安全反例矩阵、4 组受控消融实验方案）。
  - 完成 **M2.2**：新建 `core/pq-veil-zk`，实现 Rescue-Prime `Rp64_256` 4 叉内容树 `rp_hash.rs` 及无原图后序 DFS 联合树状态机参照验证器 `state_machine.rs`，覆盖 `Redact`/`BoxBlur`/`Mosaic` 与 CE-1..CE-6 反例。
  - 完成 **M2.3 & M2.4**：基于 `winterfell 0.13.1` 实现真实透明后量子 STARK 电路 `stark/joint_tree_air.rs`（DFS 状态机 AIR）与 `stark/pixel_op_air.rs`（三大确定性整数算子 AIR），以及支持全部 4 组消融模式（G1/G2/G3/G4）的统一分段链式证明器 `stark/chunked_prover.rs`，通过 `StarkSecurityLevel::Pq128`（≥128-bit FRI 后量子安全）实测及 CE-7 跨段拼接攻击拦截。
### 2026-12-18 (Phase 2 核心算法创新与实测消融 — HierFold-PQ & M2.5)
- **关键决策 (`ADR-007`)**：针对通用“SuperNeo + Akita + Whiteout”组合的 4 大数学短板（异构范数错配、前后端双承诺转换损耗、只读邻域重复展开、串行 2-to-1 深度过深），提出并纯 Rust 实现面向图像四叉树局部编辑的端到端 128-bit 后量子格基折叠方案 **HierFold-PQ**（Goldilocks $R_q = \mathbb{Z}_q[X]/(X^{256}+1), \kappa=5, n_{\text{eff}}=1280, \delta_0 \approx 1.0037$），融合 4 项创新：(1) BHND 双轨异构延迟分解；(2) 四叉树同构 4-to-1 分层折叠；(3) LogUp 只读邻域同态单次注入；(4) 同环双轨独立盲化一体化零知识 Decider（含 Lyubashevsky 拒绝采样与 $\log m$ 轮对折压缩）。
- **两轮实测与迭代优化**：
  - Round 1 实测抓出 LogUp 逐像素费马求逆瓶颈（`Mosaic s=8` 215 ms）与高轨独立承诺 +20 KB 冗余；
  - Round 2 引入 **Montgomery 批量求逆 + 去重重数缓存** 与 **同环单承诺双轨盲化融合**，实测 `BoxBlur` 折叠提速 **4.3×**、`Mosaic` 折叠提速 **11.3×**、全算子证明体积再降 **21 KB**（降至 `81.2–101.2 KB`，严格 $O(1)$，比 50% 编辑面积下的 Winterfell PQ-128 STARK 小 **6.8×**，验证快 **4.7×**）。
- **完成内容**：
  - 新增 `core/pq-veil-zk/src/hierfold/{mod.rs, ring.rs, folding.rs, decider.rs}`（256-pt Goldilocks NTT 12.0×、稀疏挑战直接卷积 89.8×、显式 3 大约束电路残差 `ThreeConstraintBinding` 与 `public_inputs_hash_hex`）；
  - 完成 **M2.6（Web 平台端到端集成）**：将 `HierFold-PQ` 128-bit 零知识证明完整接入 `web/pq-veil-server`（`/api/v1/edit/pack` 离线生成证明，`/api/v1/sanitizer/submit` 解除 HTTP 501 占位真实验证，`/api/v1/verify` 无原图全链校验 + `TamperZkProof` 反例 6 拦截）与 `web/frontend/index.html`；
  - 新增 `bench/pq-veil-bench/src/phase2_bench.rs`（含 **Exp-P2-6 `1024×1024` 百万像素高清大图消融与跨范式对比**），归档 6 份原始 CSV（`bench/results/phase2/exp_p2_1..6.csv`）与 5 张矢量 SVG 图（`fig_p2_1..5.svg`）；
  - 完善论文式报告 `docs/PHASE2_TECHNICAL_REPORT.md`（补充符号表、BHND 范数定理、128-bit 安全核算、有限域余数防环绕、LogUp 单射证明及 `1024×1024` 实测数据与图表）；
  - 执行阶段二 `code-review` 并修复 4 项安全与防 DoS 隐患（`FastRng` Drop 内存清零、`AjtaiCommitment` 秩与 `orig_len` 防越界/防绕过校验、`dim_low/dim_high` 上限防 OOM DoS、Web `/api/v1/sanitizer/submit` 补齐 `layout/region` 绑定与 8 MB 负载上限），打标签 `v2.0-phase2`；
  - **v2.1 密码学硬核加固（消除盲审/顶会级 3 大理论硬伤）**：
    1. 全链路挑战集升级为统一 128-bit 稀疏三元集 $\mathcal{S}_{24}$（$|\mathcal{S}_{24}| \approx 2^{135.4} > 2^{128}$）；
    2. 模块秩升级为 $\kappa = 8$（$n_{\text{eff}} = 2048, \log_2 \beta_{\text{SIS}} \le 54.9$），Decider 重构为 Greyhound/LaBRADOR 风格**常数 1 轮 $\sqrt{m}\times\sqrt{m}$ 二维矩阵折叠**（消除 $\log_2 m$ 轮指数级 Extraction Slack，实测知识提取范数 $\beta_{\text{ext}} = 2^{42.9\text{–}43.5} \ll 2^{52} < 2^{54.9}$）；
    3. 新增 `core/pq-veil-zk/src/hierfold/sumcheck.rs`，实现真实 **2-parallel 度 4 多线性 Sumcheck ZeroCheck** 密码学绑定像素级非线性约束，并将余数与松弛量比特分解真实打包入低轨维数 $m_1$；
    4. 重跑全部 6 组消融实验（含 `1024×1024` 高清大图），刷新全部 5 张矢量图与 `docs/PHASE2_TECHNICAL_REPORT.md`，全工作区 23/23 测试 0 警告通过，打标签 `v2.1-phase2`；
    5. 新增 `bench/pq-veil-bench/src/external_baselines_bench.rs`，在 Apple M2 上直接实测 4 个真实第三方官方 ZKP 库（`ark-groth16 0.5.0` / `halo2_proofs 0.4.2` / `nova-snark 0.76.0` / `winterfell 0.13.1`）与 `HierFold-PQ` 的正面对比（归档 `exp_p2_7_external_mainstream.csv` 与图 6/图 7），并清理仓库临时审查产物、更新 `README.md` 归档提交。
- **下一步计划**：
  - 进入 **阶段三（研究内容三）**：实现可信缓存增量验证（`VerifyMode::CachedIncremental`）与端到端系统综合评测。
