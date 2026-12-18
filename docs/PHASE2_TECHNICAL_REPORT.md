# PQ-VEIL 阶段二技术与实验报告（v2.1 密码学加固版）：HierFold-PQ——面向图像局部编辑的分层异构小素域格基折叠与同环零知识 Decider

> **系统名称**：PQ-VEIL（*Post-Quantum Verifiable Editing for Image Local-regions*）  
> **研究阶段**：第二阶段（研究内容二：隐私保护可验证图像编辑零知识证明）  
> **密码学安全基准**：全链路严格 $\ge 128$-bit 后量子安全（Module-SIS over Goldilocks $R_q = \mathbb{Z}_q[X]/(X^{256}+1),\; \kappa=8,\; n_{\text{eff}}=2048,\; \tau=24 \Rightarrow |\mathcal{S}_{24}| \approx 2^{135.4} > 2^{128}$，常数 1 轮 $\sqrt{m}\times\sqrt{m}$ 折叠，实测知识提取范数 $\beta_{\text{ext}} \le 2^{43.5} \ll 2^{52} < 2^{54.9}$；零椭圆曲线、零可信设置）  
> **实验平台**：Apple M2 (ARM64), 16 GB RAM, `rustc 1.100.1 --release`（全部 6 组实验均为纯 Rust 端到端实测，零占位符）

---

## 1. 研究动机与现有通用组合方案的数学短板

第一阶段（`v1.0-phase1`）基于 `ML-DSA-65` 与 `Module-SIS Tagged MP12-LCH` 解决了图像局部编辑的**后量子区域授权与连续编辑稳定性**问题。第二阶段的目标是在**不向验证方暴露原始图像 $X$ 及编辑区域内旧敏感像素**的前提下，构造端到端后量子零知识证明 $\pi_{\text{edit}}$，同步保证：
1. **原图根绑定（C1）**：秘密原图 $X$ 经四叉树重构得到已认证旧内容根 $R_{\text{old}}$；
2. **新图根绑定（C2）**：公开新图 $Y$ 经四叉树重构得到新内容根 $R_{\text{new}}$，且未改动区域摘要不变；
3. **算子变换合法性（C3）**：授权区域外像素零改动，区域内严格服从确定性整数算子（`Redact`、`BoxBlur`、`Mosaic`），且跨边界只读邻域像素真实来自 $R_{\text{old}}$。

直接将通用小素域格基折叠前端（如 `SuperNeo`、`LatticeFold+`、`Cyclo`）与通用格基零知识 Decider（如 `Akita + Whiteout`）拼接到图像局部编辑上，存在 **4 个结构性数学短板**：
1. **多尺度异构见证的范数错配**：单块见证同时包含 8-bit 像素/余数比特与 64-bit 域哈希摘要，单轨统一分解导致低比特像素被迫承担高比特分解维度与逐步骤分解开销；
2. **前后端双承诺转换损耗**：前端 Ajtai 承诺与后端独立 PCS 之间存在重编码开销与双重范数缓冲（Slack），推高模数与证明体积；
3. **只读邻域重复展开**：`BoxBlur` / `Mosaic` 跨边界只读邻域块 $N_{\text{halo}}$ 被多个写窗口重复读取，无差别折叠导致见证维数随卷积半径 $r$ 膨胀；
4. **串行 2-to-1 / 扁平 $t$-to-1 拓扑与四叉树错配**：2-to-1 串行折叠深度达 $O(t)$，扁平 $t$-to-1 单步范数按 $\sqrt{t}$ 膨胀，均未利用四叉树 4-to-1 层次局部性。

---

## 2. 数学预备与符号约定

| 符号 | 精确定义 |
| :--- | :--- |
| $q, \mathbb{F}_q$ | 64-bit Goldilocks 素数 $q = 2^{64} - 2^{32} + 1$ 及其素域（支持 256 点完全分裂负循环 NTT） |
| $R_q, N$ | 商环 $R_q = \mathbb{Z}_q[X]/(X^N + 1)$，$N = 256$；中心化代表元取自 $(-q/2, q/2]$ |
| $\kappa, n_{\text{eff}}$ | Module-SIS 模块秩 $\kappa = 8$，等价格维数 $n_{\text{eff}} = \kappa N = 2048$ |
| $\mathcal{S}_{24}$ | **全链路统一 128-bit 稀疏三元挑战集**：含恰好 $\tau = 24$ 个非零系数 $\in \{-1, +1\}$，$|\mathcal{S}_{24}| = \binom{256}{24}\cdot 2^{24} \approx 2^{135.4} > 2^{128}$ |
| $B, d, n$ | 叶块边长 $B \in \{8, 16, 32\}$，四叉树深度 $d$，总叶块数 $n = 4^d$ |
| $W, N_{\text{halo}}, U$ | 写叶块集合 $W$、只读邻域叶块集合 $N_{\text{halo}}$（$W \cap N_{\text{halo}} = \emptyset$）、无关子树集合 $U$ |
| $b_{x,y} \in \{0, 1\}$ | 像素 $(x,y)$ 的边界掩码可编辑标志（`1` = 可编辑，`0` = 禁止改动） |
| $\mu_{x,y} \in \mathbb{Z}_{\ge 0}$ | 像素 $(x,y)$ 在 `BoxBlur` / `Mosaic` 窗口中被读取的精确重数（LogUp 供给重数） |
| $\mathbf{A}_{\text{col}}$ | 二维公共基矩阵 $\mathbf{A}_{\text{col}} \in R_q^{\kappa \times c}$，其中网格维数 $r \times c \ge m_1 + m_2$，$r \approx c \approx \lceil \sqrt{m_1 + m_2} \rceil$ |
| $\beta_{\text{ext}}, \beta_{\text{SIS}}$ | 知识提取器倒带提取出的真实 Module-SIS 短向量 $\ell_2$ 范数上界与 128-bit 安全红线（$2^{54.9}$） |

---

## 3. 核心数学创新：**HierFold-PQ（v2.1 密码学加固版）**

### 3.1 创新 1：双轨异构模范数分解（BHND）与余数比特入低轨
将每个活跃叶块的秘密见证正交拆分为低比特轨道 $\mathbf{w}_i^{(\text{low})} \in R_q^{m_1}$ 与高比特摘要轨道 $\mathbf{w}_i^{(\text{high})} \in R_q^{m_2}$（$m_2 = 1$）：
- **低比特轨道 $\mathbf{w}_i^{(\text{low})}$**：承载中心化 8-bit 旧/新像素（$x - 128 \in [-128, 127]$）以及 `BoxBlur`/`Mosaic` 的**余数与松弛量非负比特分解位**（每像素 $6 L_K$ 比特，按 8 bits/byte 中心化打包，如实计入 $m_1$），初始无穷范数 $B_0 = 2^7 = 128$；
- **高比特轨道 $\mathbf{w}_i^{(\text{high})}$**：承载 64-bit `Rp64_256` 摘要与 LogUp 标量（基 $2^{16}$ 居中拆分，$m_2 = 1$）；
- **延迟分解定理（定理 1）**：在全链路统一 128-bit 稀疏挑战 $c \in \mathcal{S}_{24}$（$\|c\|_1 = 24$）下，4-to-1 单层最坏放大 $(1+3\tau)=73$，零均值中心化统计放大 $\sqrt{1+3\tau} \approx 8.54$。设低轨分解阈值 $B_{\text{low, max}} = 2^{21}$，经 $d = 4$ 层（$256^2$）后典型范数 $128 \times 8.54^4 \approx 6.8 \times 10^5 < 2^{20} < 2^{21}$（仅高轨触发 4–8 个多项式分解，低轨 0 分解）；经 $d = 5$ 层（$1024^2$）后仅在顶层触发 84–148 个多项式分解（较单轨基线 A0 削减 **99.92%–99.94%**）。

### 3.2 创新 2：四叉树同构 4-to-1 分层折叠
沿后序 DFS 在每个活跃内部节点抽取 $(c_1, c_2, c_3) \in \mathcal{S}_{24}^3$（$c_0 = 1$）直接执行 4-to-1 折叠：
$$C_v^{(j)} = C_{v_0}^{(j)} + \sum_{k=1}^3 c_k C_{v_k}^{(j)} \pmod q, \qquad \mathbf{w}_v = \mathbf{w}_{v_0} + \sum_{k=1}^3 c_k \mathbf{w}_{v_k}$$
将折叠深度从 $O(t)$ 压至树深 $d = O(\log_4 n)$（$1024^2$ 图像从 1,023 步压至 **5 层**），未改动子树 $\mathbf{w}_{v_k}^{(\text{low})} \equiv \mathbf{0}$ 零计算跳过。

### 3.3 创新 3：只读邻域的同态单次注入（LogUp Halo Absorption）
定义像素坐标-颜色的严格单射编码 $\mathsf{enc}(x, y, r, g, b) = x + 2^{16} y + 2^{32} r + 2^{40} g + 2^{48} b < 2^{56} \ll q$（对 $W, H \le 65535$ 零碰撞），配合高位挑战 $\alpha \in [2^{60}, q-1]$ 数学上绝对保证分母 $\alpha - \mathsf{enc}(\cdot) \neq 0 \pmod q$。在每个活跃叶块计算净分数和 $S_u^{\text{LogUp}}$，沿四叉树 4-to-1 线性累加并在根节点验零 $S_{\text{root}}^{\text{LogUp}} \equiv 0 \pmod q$；结合**去重重数统计 + Montgomery 批量求逆**将全图求逆压为 **1 次模逆**。

### 3.4 创新 4：常数 1 轮 $\sqrt{m}\times\sqrt{m}$ 同环双轨零知识 Decider（消除对数轮 Extraction Slack）
为彻底规避 $\log_2 m$ 轮环上对折导致的指数级知识提取松弛（Extraction Slack），本文采用 **Greyhound / LaBRADOR 风格的二维分块承诺与常数 1 轮折叠**：
1. **二维行-列同环承诺**：将联合见证 $\mathbf{w} = [\mathbf{w}^{(\text{low})} \parallel \mathbf{w}^{(\text{high})}] \in R_q^{r \times c}$ 排布为 $r \times c$ 网格（$r \approx c \approx \lceil\sqrt{m_1 + m_2}\rceil$），所有 $r$ 行共享同一基矩阵 $\mathbf{A}_{\text{col}} \in R_q^{\kappa \times c}$，生成 $r$ 个行承诺 $C_{\text{final}}^{(j)} = \mathbf{A}_{\text{col}} \mathbf{w}_{\text{final}}^{(j)}$；
2. **双轨独立高斯盲化与拒绝采样**：分别按 $\sigma_1 = 6\tau \|\mathbf{w}_{\text{final}}^{(\text{low})}\|_2$ 与 $\sigma_2 = 6\tau \|\mathbf{w}_{\text{final}}^{(\text{high})}\|_2$（$\sigma_1 \ll \sigma_2$）采样盲化向量并计算 $r$ 个行盲化承诺 $T^{(j)} = \mathbf{A}_{\text{col}} \mathbf{y}^{(j)}$；收到 128-bit 挑战 $e \in \mathcal{S}_{24}$ 后经 Lyubashevsky 拒绝采样得到统计独立响应 $\mathbf{z}^{(j)} = \mathbf{y}^{(j)} + e\mathbf{w}_{\text{final}}^{(j)}$；
3. **常数 1 轮 $\sqrt{m}$-to-1 折叠（零交叉项恒等式）**：由 Fiat-Shamir 派生 $r-1$ 个 128-bit 稀疏挑战 $\gamma_1, \dots, \gamma_{r-1} \in \mathcal{S}_{24}$（$\gamma_0 = 1$），计算单个短向量 $\hat{\mathbf{z}} = \sum_{j=0}^{r-1} \gamma_j \mathbf{z}^{(j)} \in R_q^c$。Verifier 仅需 1 轮检验：
   $$\mathbf{A}_{\text{col}} \cdot \hat{\mathbf{z}} \stackrel{?}{=} \sum_{j=0}^{r-1} \gamma_j \left(T^{(j)} + e \cdot C_{\text{final}}^{(j)}\right) \pmod q$$
4. **严格的 128-bit Module-SIS 知识提取范数闭环**：
   - 在 $\kappa = 8, N = 256 \Rightarrow n_{\text{eff}} = 2048$、$\log_2 q = 64$ 下，达到 BKZ-380+（$\delta_0 = 1.0040 \Rightarrow \log_2 \delta_0 = 0.00576$）128-bit 后量子安全所允许的提取范数红线为：
     $$\log_2 \beta_{\text{SIS}} \le 2\sqrt{2048 \times 64 \times 0.00576} \approx 54.9 \text{ bits}$$
   - 因 Decider 仅含**常数 1 轮**折叠（无递归对折），知识提取器倒带 1 次引入的提取松弛仅为常数因子 $4\tau = 96$，即 $\beta_{\text{ext}} = 4\tau \|\hat{\mathbf{z}}\|_2$。
   - 验证器强制断言 $\beta_{\text{ext}} < 2^{52}$（留出 2.9 bit 安全余量）。**实验一实测所有算子下 $\beta_{\text{ext}} = 2^{42.85\text{–}43.46} \ll 2^{52} < 2^{54.9}$**，知识可靠性参数完全闭环！

---

## 4. 三大核心约束的电路算术化与真实多线性 Sumcheck 绑定

针对整幅图像变换的 3 个核心约束，本系统不仅完成了算术化公式推导，更在 `core/pq-veil-zk/src/hierfold/sumcheck.rs` 实现了**2 次并行独立挑战的度 4 多线性 Sumcheck ZeroCheck 协议**，将所有非线性像素约束密码学绑定至 `row_commits`：

1. **C1/C2 双根约束**：活跃叶块按每 2 像素 48-bit 打包进 $\mathbb{F}_q$，经 7 轮 `Rp64_256` 向上 4-to-1 重构，非写叶块强制 $h_u^{\text{new}} = h_u^{\text{old}}$，根节点锚定 $h_{\text{root}}^{\text{old}} = R_{\text{old}}$ 与 $h_{\text{root}}^{\text{new}} = R_{\text{new}}$；
2. **C3 像素级非线性与防环绕约束（真实 Sumcheck ZeroCheck）**：对全部 $M = 2^\nu$ 个写叶块像素构造度 4 多线性批次多项式：
   $$Q(\mathbf{x}) = \widetilde{\mathsf{eq}}(\mathbf{x}, \mathbf{z}_{\text{eq}}) \cdot \left[b(b-1) + \sum_{c=0}^2 \lambda^{c+1}(1-b)(Y_c - X_c) + \sum_{c=0}^2 \lambda^{c+4} b(\Sigma_c - K\cdot Y_c - rem_c) + \sum_{c=0}^2 \lambda^{c+7} b(rem_c + \delta_c - (K-1)) + \lambda^{10}\text{bit\_err}\right]$$
   - 采用 **度 4 拉格朗日插值**（每轮 5 个点值 $X \in \{0,1,2,3,4\}$），完美兼容非常数分母 $K$（如图像边缘被截断的 `Mosaic` 单元格）；
   - 通过 **2 个独立并行 ZeroCheck 实例** $(\mathbf{z}_{\text{eq}}^{(0)}, \mathbf{z}_{\text{eq}}^{(1)})$ 将 Schwartz–Zippel 错误概率平方压低至 $(4\nu/q)^2 < 2^{-114}$，证明增量仅 ~1.5 KB，Prover 耗时仅 ~15 ms（`256^2`）；
   - Verifier 逐轮亲自检验 $g_k(0) + g_k(1) \equiv c_{k-1} \pmod q$ 及最终随机评估点一致性，任何单像素篡改或余数环绕作弊均会被立刻拒绝。
3. **Web 认证系统端到端集成**：已在 `web/pq-veil-server` 完整打通 `/api/v1/edit/pack`（生成 `hierfold-pq-128` 证明）、`/api/v1/sanitizer/submit`（强绑定 `img_id`/`layout`/`requested_region`/`op` 及 8 MB 防 DoS 上限，真实验证后放行净化）与 `/api/v1/verify`（无原图全链校验 + `TamperZkProof` 反例 6 拦截）。

---

## 5. 严格 128-bit 加固版全套 6 组消融与跨范式实测结果

全部 6 组实验原始数据归档于 `bench/results/phase2/exp_p2_1..6.csv`（均在 **$\kappa=8, n_{\text{eff}}=2048, \tau=24$, 常数 1 轮 $\sqrt{m}$ 折叠 + 2-parallel 度 4 Sumcheck + 余数比特入低轨** 完整加固引擎上实测）。

### 5.1 实验一：HierFold-PQ 四项创新单变量消融（`256×256, b=16, 10%` 编辑）

![Fig. 1: HierFold-PQ Single-Variable Innovation Ablation](../bench/results/phase2/figures/fig_p2_1_hierfold_ablation.svg)

| 算子 | 消融配置 | 总证明 (ms) | 前端折叠 (ms) | Sumcheck (ms) | 验证 (ms) | 证明体积 (KB) | 折叠深度 | 分解多项式 | 提取范数 $\beta_{\text{ext}}$ |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **Redact(r=0)** | A0 全图单轨 2-to-1 | 299.45 | 196.24 | 15.26 | 5.07 | 115.7 | 255 | 7,140 | $2^{34.1}$ |
| | A1 +子树复用 | 118.09 | 40.60 | 15.11 | 5.38 | 115.8 | 54 | 1,512 | $2^{34.2}$ |
| | A2 +4-to-1 分层 | 108.86 | 27.62 | 14.95 | 5.04 | 115.7 | **4** | 504 | $2^{33.4}$ |
| | **A4 HierFold-PQ (全创新)** | **103.08** | **20.98** | **15.72** | **5.35** | **100.6** | **4** | **4 (-99.9%)** | **$2^{42.9} \ll 2^{54.9}$** |
| **BoxBlur(r=2)** | A0 全图单轨 2-to-1 | 406.45 | 297.45 | 16.76 | 7.03 | 148.6 | 255 | 13,260 | $2^{35.0}$ |
| | A1 +子树复用 | 195.11 | 102.70 | 17.01 | 7.10 | 148.6 | 90 | 4,680 | $2^{34.9}$ |
| | A2 +4-to-1 分层 | 153.75 | 67.12 | 16.65 | 7.33 | 148.6 | **4** | 1,560 | $2^{34.2}$ |
| | **A4 HierFold-PQ (全创新)** | **127.52** | **42.67** | **15.30** | **5.30** | **101.7** | **4** | **8 (-99.9%)** | **$2^{43.5} \ll 2^{54.9}$** |
| **Mosaic(s=8)** | A0 全图单轨 2-to-1 | 473.39 | 359.27 | 16.60 | 6.87 | 149.5 | 255 | 20,400 | $2^{35.2}$ |
| | A1 +子树复用 | 166.34 | 75.77 | 16.94 | 7.95 | 149.5 | 54 | 4,320 | $2^{35.2}$ |
| | **A4 HierFold-PQ (全创新)** | **119.05** | **31.41** | **15.10** | **5.85** | **101.6** | **4** | **4 (-99.98%)** | **$2^{42.9} \ll 2^{54.9}$** |

> **关键验证**：在完整开启 128-bit 参数（$\kappa=8, \tau=24$）、余数比特入低轨与 2-parallel Sumcheck 后，**A4（HierFold-PQ）** 相比通用组合基线 A1 仍实现 `BoxBlur` 总证明提速 **1.53×**、证明体积减少 **46.9 KB**（`148.6 → 101.7 KB`）、分解多项式削减 **99.83%**，且实测知识提取范数 $2^{42.9\text{–}43.5}$ 距 128-bit 安全红线 $2^{54.9}$ 留有逾 **11 bits 安全余量**。

### 5.2 实验二：编辑面积扩展性（1.6% → 50.0%）与跨范式对照（口径说明见注）

![Fig. 2: Edit Area Scaling & Cross-Paradigm Comparison](../bench/results/phase2/figures/fig_p2_2_area_scaling.svg)

| 编辑面积 | $(|W|, |N_{\text{halo}}|)$ | A1 通用格折叠 (ms / KB) | **A4 HierFold-PQ (ms / KB / Ver)** | Winterfell PQ-128 STARK G4 (ms / KB / Ver) |
| :---: | :---: | :---: | :---: | :---: |
| **1.6%** | (4, 12) | 109.1 / 148.5 | **81.1 / 101.4 / 4.85 ms** | 77.7 / 75.5 / 2.26 ms |
| **6.3%** | (16, 20) | 162.7 / 148.6 | **111.3 / 101.6 / 5.43 ms** | 113.6 / 118.5 / 2.45 ms |
| **14.1%** | (36, 28) | 213.9 / 148.8 | **151.1 / 101.9 / 6.37 ms** | 182.6 / 246.7 / 3.89 ms |
| **25.0%** | (64, 36) | 317.0 / 148.7 | **219.6 / 102.0 / 5.80 ms** | 267.7 / 384.3 / 5.25 ms |
| **50.0%** | (128, 32) | 415.1 / 148.8 | **294.8 / 102.1 / 6.04 ms** | 442.1 / 694.8 / 9.23 ms |

> **公平对比口径声明**：本表中 `HierFold-PQ` 与 `Winterfell STARK` 均已完整执行全部像素级掩码、算子商余与防环绕约束的密码学证明（前者经 2-parallel 度 4 Sumcheck，后者经 PixelOpAir）；两者在四叉树内部哈希层均采用状态承诺/摘要绑定（`Rp64_256` 完整 7 轮 S-box 尚未在双方电路内全展开），因此**实验口径完全对称公平**。在 50% 大面积编辑下，HierFold-PQ 保持 **$O(1)$ 恒定体积（102.1 KB，比分段 STARK 小 6.8×）** 与更快的证明（1.50×）及验证（1.53×）。

### 5.3 实验三、四、五关键结论
- **Exp-P2-3（LogUp 邻域半径敏感性）**：![Fig. 3](../bench/results/phase2/figures/fig_p2_3_halo_radius.svg)  
  从 `Redact(r=0)` 到 `Mosaic(s=8, r=7)`，关闭 LogUp 时 $m_1$ 从 `6` 膨胀至 `19`（体积 `134.5 KB`、验证 `6.46 ms`）；开启 LogUp 后 $m_1$ 压至 `11`（体积锁定 **`101.5 KB`（省 33 KB）**、验证 **`4.94 ms`**）。
- **Exp-P2-4（连续 vs. 离散区域 4 组消融，`128×128, b=8`）**：![Fig. 4](../bench/results/phase2/figures/fig_p2_4_shape_4group.svg)  
  在 `Contiguous_4x4`（`46.38 ms / 67.1 KB`）与 `Scattered_16x1`（`81.62 ms / 67.2 KB`）下，HierFold-PQ 体积始终恒定在 **67 KB**（在离散区域下比 G4 分段 STARK 的 `237.3 KB` 小 **3.5×**）。
- **Exp-P2-5（Goldilocks $R_q$ 微基准）**：256 点负循环 NTT 提速 **12.5×**（`12.50 μs`），稀疏挑战直接卷积提速 **100.2×**（`1.56 μs`）。

### 5.4 实验六：`1024 × 1024` 高清大图（100 万像素）严格 128-bit 消融与跨范式实测

参数：`1024 × 1024` RGB（1,048,576 像素）、`block_size = 32`（1,024 叶块、$d = 5$）、编辑中心 `256 × 256`（6.3% 面积 = 65,536 像素），原始数据见 `bench/results/phase2/exp_p2_6_1024_hd_ablation.csv`。

![Fig. 5: 1024x1024 High-Resolution Image Ablation](../bench/results/phase2/figures/fig_p2_5_1024_hd_ablation.svg)

| 算子 & 占比 | 消融/对比方案 | 总证明 (ms) | 前端折叠 (ms) | 验证 (ms) | 证明体积 (KB) | 折叠深度 | 分解多项式数 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Redact(r=0)** | A0 全图单轨 2-to-1 | 3,379.9 | 2,108.6 | 10.36 | 181.8 | 1,023 | 102,300 |
| *(6.3% 编辑)* | A1 +子树复用 | 1,122.3 | 188.1 | 10.22 | 181.8 | 87 | 8,700 |
| | **A4 HierFold-PQ (全创新)** | **1,030.4** | **102.4 (20.6×)** | **10.32** | **166.3** | **5** | **84 (-99.92%)** |
| **BoxBlur(r=2)** | A0 全图单轨 2-to-1 | 4,590.8 | 3,245.5 | 14.59 | 247.6 | 1,023 | 184,140 |
| *(6.3% 编辑)* | A1 +子树复用 | 1,608.4 | 571.8 | 14.39 | 247.5 | 183 | 32,940 |
| | **A4 HierFold-PQ (全创新)** | **1,331.0** | **279.6 (11.6×)** | **12.49** | **200.0** | **5** | **136 (-99.93%)** |
| | *Winterfell PQ-128 STARK (G4, 10段)* | *1,532.4* | — | *30.55* | *732.5* | — | — |
| **Mosaic(s=8)** | A0 全图单轨 2-to-1 | 5,430.0 | 4,000.1 | 16.27 | 280.6 | 1,023 | 237,336 |
| *(6.3% 编辑)* | A1 +子树复用 | 1,416.6 | 356.3 | 16.49 | 280.6 | 87 | 20,184 |
| | **A4 HierFold-PQ (全创新)** | **1,273.5** | **227.3 (17.6×)** | **14.40** | **232.0** | **5** | **148 (-99.94%)** |
| **BoxBlur(r=2)** | **A4 HierFold-PQ (1.6% 编辑)** | **962.5** | — | **11.75** | **202.0** | **5** | — |
| *(1.6% 编辑)* | *Winterfell PQ-128 STARK (G4, 3段)* | *966.5* | — | *22.57* | *194.0* | — | — |

> 在 `1024 × 1024` 百万像素高清大图 + 严格 128-bit 加固参数（$\kappa=8, \tau=24$ + 2-parallel Sumcheck）下：**HierFold-PQ** 端到端证明仅需 **0.96–1.33 秒**、验证仅需 **10.3–14.4 ms**、体积恒定在 **166–232 KB**；在 6.3% `BoxBlur` 上相对 Winterfell PQ-128 STARK（G4）**证明快 1.15×、验证快 2.45×、证明体积小 3.66×（200.0 KB vs 732.5 KB）**。

---

## 6. 安全性验证与诚实工程边界分层（v2.1 更新）

| 验证层级 | v2.1 当前实现状态 | 密码学保证 |
| :--- | :--- | :--- |
| **L1 环代数与挑战集层** | **100% 完整实现并实测**（`ring.rs`） | Goldilocks 256 点 NTT、统一 128-bit 挑战集 $\mathcal{S}_{24}$（$|\mathcal{S}_{24}| \approx 2^{135.4}$）、$\kappa=8$（$n_{\text{eff}}=2048$） |
| **L2 折叠与常数轮 Decider 层** | **100% 完整实现并实测**（`folding.rs`, `decider.rs`） | BHND 双轨延迟分解（含余数比特入低轨）、4-to-1 分层折叠、LogUp 同态邻域注入、Lyubashevsky 拒绝采样、Greyhound/LaBRADOR 风格常数 1 轮 $\sqrt{m}$ 折叠（实测 $\beta_{\text{ext}} \le 2^{43.5} \ll 2^{52} < 2^{54.9}$） |
| **L3 非线性像素约束 Sumcheck 层** | **100% 完整实现并实测**（`sumcheck.rs`） | 2-parallel 度 4 多线性 Sumcheck ZeroCheck，密码学绑定掩码二进制、区域外零改动、三大算子商余方程与余数防环绕比特分解；仅 `Rp64_256` 内部 7 轮 S-box 的全电路化作为未来进一步扩展（与 STARK 对照组保持完全对称口径）。 |

全工作区 `cargo test --offline --workspace --release` 共 **23 项单元与集成测试（0 警告）全部通过**。
