# PQ-VEIL 开发日志 (DEVLOG)

> **给后续协作者 / AI Agent 的说明**：  
> 本文件用于记录 PQ-VEIL 的架构决策、当前进度与下一步计划。在开始任何新任务前，请先阅读本文件与 `docs/SPEC_PHASE1.md`。每次完成一个有意义的里程碑后，请在底部追加日志并更新“当前状态”。

---

## 一、当前状态总览

- **当前阶段**：**阶段一（研究内容一：M1.1 ~ M1.7）已全部圆满完成！准备进入阶段二（研究内容二：ZKP 编辑合法性证明）**
- **最新进度**：
  - 已完成 **M1.7** Web 平台原型 v1（预留 `ProofPayload::Phase2ZkProof` 与 `VerifyMode::CachedIncremental` 向后兼容接口）并通过安全审查；
  - 优化 `lch.rs` 用户态 ChaCha12 CSPRNG（提速 23–38×），并新增正式 ≥ 128-bit 后量子 SIS 参数 `LchParams::pq_128()`（$n=384, q=2^{22}, m=9216, \delta_0 \approx 1.0038$）；
  - 完成 **M1.6** 严格 128-bit 控制变量全套 5 组定量实验（零 `0.000` 占位、统一紧凑二进制口径），生成报告 `bench/results/PHASE1_BENCHMARK_REPORT.md` 与 4 张高清矢量 SVG 图表（`bench/results/figures/`）。
- **下一步动作**：
  - 启动 **阶段二（研究内容二：基于子树复用与块级折叠的图像编辑合法性零知识证明）** — **M2.1**：设计并实现非折叠联合树关系基线（空间覆盖、只读邻域认证、区域内确定性整数算子约束）。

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
- [ ] **M2.1** 非折叠联合树关系基线（空间覆盖、只读邻域认证、区域内操作约束）
- [ ] **M2.2** 深度优先块级折叠与证明后端接入
- [ ] **M2.3** 区域形状、操作邻域与批处理消融实验

### 阶段三：系统集成与端到端评测（研究内容三）
- [ ] **M3.1** 将 ZK 证明无缝接入离线编辑包与 Web 平台净化/验证流程
- [ ] **M3.2** 首次完整验证 vs 缓存增量验证实现与端到端性能评测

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
  - **Module-SIS 升级**：新增 `core/pq-veil-core/src/mlch.rs`（$R_q = \mathbb{Z}_{2^{22}}[X]/(X^{256}+1), d=2 \Rightarrow n_{\text{eff}}=512, \delta_0 \approx 1.0028$），同步更新实验 5 与论文式报告 `docs/PHASE1_TECHNICAL_REPORT.md`：相比标准矩阵 SIS，`KeyGen` 提速 **7,506×**（`1.1 ms`）、公钥缩小 **150×**（`69.0 KB`）、`SanitizeEdit` 提速 **2.70×**（`445.3 ms`）、`Verify` 降至 **`65.2 ms`**。
  - **阶段一（研究内容一：M1.1 ~ M1.7）全部闭环完成并归档至 GitHub。**
- **下一步计划**：
  - 启动 **阶段二（研究内容二）— M2.1**：设计 `docs/SPEC_PHASE2.md`，选定 ZKP 证明后端，实现非折叠联合树关系基线（空间覆盖、只读邻域认证、确定性整数像素算子约束）。
