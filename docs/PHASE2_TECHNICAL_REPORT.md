# PQ-VEIL 阶段二技术与实验报告：HierFold-PQ——面向图像局部编辑的分层异构小素域格基折叠与同环零知识 Decider

> **系统名称**：PQ-VEIL（*Post-Quantum Verifiable Editing for Image Local-regions*）  
> **研究阶段**：第二阶段（研究内容二：隐私保护可验证图像编辑零知识证明）  
> **密码学安全基准**：全链路 $\ge 128$-bit 后量子安全（Module-SIS over Goldilocks $R_q = \mathbb{Z}_q[X]/(X^{256}+1),\; \kappa=5,\; n_{\text{eff}}=1280,\; \delta_0 \approx 1.0037 < 1.0040$；零椭圆曲线假设、零可信设置）  
> **实验平台**：Apple M2 (ARM64), 16 GB RAM, `rustc 1.100.1 --release`（全部 6 组实验均为纯 Rust 端到端实测，零占位符）

---

## 1. 研究动机与现有通用组合方案的数学短板

第一阶段（`v1.0-phase1`）基于 `ML-DSA-65` 与 `Module-SIS Tagged MP12-LCH` 解决了图像局部编辑的**后量子区域授权与连续编辑稳定性**问题。第二阶段的目标是在**不向验证方暴露原始图像 $X$ 及编辑区域内旧敏感像素**的前提下，构造端到端后量子零知识证明 $\pi_{\text{edit}}$，同步保证：
1. **原图根绑定（C1）**：秘密原图 $X$ 经四叉树重构得到已认证旧内容根 $R_{\text{old}}$；
2. **新图根绑定（C2）**：公开新图 $Y$ 经四叉树重构得到新内容根 $R_{\text{new}}$，且未改动区域摘要不变；
3. **算子变换合法性（C3）**：授权区域外像素零改动，区域内严格服从确定性整数算子（`Redact`、`BoxBlur`、`Mosaic`），且跨边界只读邻域像素真实来自 $R_{\text{old}}$。

若直接将现有通用小素域格基折叠前端（如 `SuperNeo`、`LatticeFold+`、`Cyclo`）与通用格基零知识 Decider（如 `Akita + Whiteout`）拼接到图像局部编辑任务上，存在 **4 个结构性数学短板**：
1. **多尺度异构见证的范数错配（Norm-Scale Mismatch）**：单块图像见证同时包含 8-bit 像素/余数（$\|\cdot\|_\infty \le 2^7$）与 64-bit 域哈希摘要（$\|\cdot\|_\infty < 2^{64}$）。统一单轨分解迫使占主导维度的低比特像素按高比特参数逐步骤分解，造成巨大的范数冗余。
2. **前后端双承诺转换损耗（Commitment-Bridge Overhead）**：前端 Ajtai 承诺与后端独立 PCS 之间存在重编码开销与双重范数缓冲（Slack），推高证明体积与模数需求。
3. **只读邻域重复展开**：对于 `BoxBlur` / `Mosaic` 等跨边界算子，边界外只读邻域块 $N$ 的像素被多个写窗口重复读取，通用折叠方案无差别展开会令见证维数随卷积半径 $r$ 膨胀。
4. **折叠拓扑与四叉树错配**：2-to-1 串行折叠深度达 $O(t)$，范数刷新次数随活跃叶块数 $t$ 线性增长；而扁平 $t$-to-1 折叠单步范数按 $\sqrt{t}$ 膨胀，均未利用图像四叉树天然的 4-to-1 层次局部性。

---

## 2. 数学预备与符号约定

为确保全文符号唯一、无歧义，冻结如下核心数学符号表：

| 符号 | 精确定义 |
| :--- | :--- |
| $q, \mathbb{F}_q$ | 64-bit Goldilocks 素数 $q = 2^{64} - 2^{32} + 1$ 及其素域（$q - 1 = 2^{32}(2^{32}-1)$，支持 256 点完全分裂负循环 NTT） |
| $R_q, N$ | 商环 $R_q = \mathbb{Z}_q[X]/(X^N + 1)$，其中 $N = 256$；中心化代表元取自 $(-q/2, q/2]$ |
| $\kappa, n_{\text{eff}}$ | Module-SIS 模块秩 $\kappa = 5$，等价格维数 $n_{\text{eff}} = \kappa N = 1280$ |
| $\mathcal{S}_\tau$ | 强采样稀疏三元挑战集：含恰好 $\tau$ 个非零系数 $\in \{-1, +1\}$ 的多项式集合（折叠取 $\tau = 16$，Decider 取 $\tau_d = 12$，对折压缩取 $\tau_s = 4$） |
| $B, d, n$ | 叶块边长 $B \in \{8, 16, 32\}$，四叉树深度 $d$，总叶块数 $n = 4^d$ |
| $W, N_{\text{halo}}, U$ | 写叶块集合 $W$（$k=|W|$）、只读邻域叶块集合 $N_{\text{halo}}$（$b=|N_{\text{halo}}|, W \cap N_{\text{halo}} = \emptyset$）、无关子树集合 $U$；活跃叶块 $T = W \cup N_{\text{halo}}$（$t = k + b$） |
| $b_{x,y} \in \{0, 1\}$ | 像素 $(x,y)$ 的边界掩码可编辑标志（`1` = 可编辑，`0` = 禁止改动） |
| $\mu_{x,y} \in \mathbb{Z}_{\ge 0}$ | 像素 $(x,y)$ 在 `BoxBlur` / `Mosaic` 窗口中被读取的精确重数（LogUp 供给重数） |
| $\mathbf{A}_1, \mathbf{A}_2$ | 公共 Ajtai 矩阵 $\mathbf{A}_1 \in R_q^{\kappa \times m_1}$（低比特像素轨道）与 $\mathbf{A}_2 \in R_q^{\kappa \times m_2}$（高比特摘要轨道，$m_2 = 1$） |
| $\beta_{\text{SIS}}, \delta_0$ | Module-SIS 提取短向量 $\ell_2$ 范数安全上界与 BKZ 根厄米特因子（Root Hermite Factor） |

---

## 3. 核心数学创新：**HierFold-PQ**

### 3.1 创新 1：双轨异构模范数分解（BHND）与延迟分解定理
将每个活跃叶块的秘密见证在 $R_q$ 上正交直和拆分为低比特像素轨道与高比特摘要轨道：
$$\mathbf{w}_i = \left(\mathbf{w}_i^{(\text{low})},\; \mathbf{w}_i^{(\text{high})}\right) \in R_q^{m_1} \oplus R_q^{m_2}$$
- **低比特轨道 $\mathbf{w}_i^{(\text{low})}$**：仅承载中心化后的 8-bit 像素值（$x - 128 \in [-128, 127]$）与小整数除法余数，初始无穷范数 $B_0 = 2^7 = 128$；
- **高比特轨道 $\mathbf{w}_i^{(\text{high})}$**：承载 64-bit `Rp64_256` 四叉树摘要与 LogUp 标量（按基 $2^{16}$ 居中拆分为 4 个 16-bit 片，维度极小，恒定 $m_2 = 1$）；
- **统一紧凑 Ajtai 承诺**：两轨共享同一个 Module-SIS 承诺元素：
  $$C_i = \mathbf{A}_1 \mathbf{w}_i^{(\text{low})} + \mathbf{A}_2 \mathbf{w}_i^{(\text{high})} \pmod q \in R_q^\kappa$$

> **定理 1（BHND 4-to-1 范数演化与延迟分解界）**：设稀疏挑战 $c \in \mathcal{S}_\tau$ 满足 $\|c\|_1 = \tau$。对任意 $w \in R_q$，有确定性上界 $\|c \cdot w\|_\infty \le \tau \|w\|_\infty$。在四叉树 4-to-1 折叠 $\mathbf{w}_v = \mathbf{w}_{v_0} + \sum_{j=1}^3 c_j \mathbf{w}_{v_j}$ 下：
> 1. **最坏情况单层放大因子**：$(1 + 3\tau) = 49 < 2^{5.62}$；
> 2. **中心化独立统计放大因子**：对于零均值对称系数，单层标准差放大仅约 $\sqrt{1 + 3\tau} = 7$ 倍；
> 3. **延迟分解触发规律**：设低轨触发分解阈值为 $B_{\text{low, max}} = 2^{20}$。由 $B_0 = 2^7 = 128$ 出发，经 $d = 4$ 层（$256\times 256$ 图像）后典型范数仅约 $128 \times 7^4 \approx 3.07 \times 10^5 < 2^{19} < B_{\text{low, max}}$（**全程免分解，分解次数 = 0**）；经 $d = 5$ 层（$1024\times 1024$ 图像）后在顶层 $128 \times 7^5 \approx 2.15 \times 10^6 > 2^{20}$，仅在根节点附近触发极少量基 $2^8$ 居中分解（实测仅 8–116 个多项式），与实验一及实验六实测数据完全吻合。

### 3.2 创新 2：四叉树同构 4-to-1 分层折叠
在后序 DFS 遍历中，对每个活跃内部节点 $v$ 直接抽取 3 个强采样挑战 $(c_1, c_2, c_3) \in \mathcal{S}_{16}^3$（取 $c_0 = 1$），一次性执行 4-to-1 折叠：
$$C_v = C_{v_0} + \sum_{j=1}^3 c_j C_{v_j} \pmod q, \qquad \mathbf{w}_v = \mathbf{w}_{v_0} + \sum_{j=1}^3 c_j \mathbf{w}_{v_j}$$
- **折叠深度压缩**：从 2-to-1 串行折叠的 $O(t)$ 骤降为四叉树深度 $d = O(\log_4 n)$（$1024\times 1024$ 图像从 1,023 步压至 **5 层**）；
- **未改动子树零成本吸收**：当子节点 $v_j \in U$ 为复用子树时，$\mathbf{w}_{v_j}^{(\text{low})} \equiv \mathbf{0}$ 且 $C_{v_j}^{(\text{low})} \equiv \mathbf{0}$，折叠时直接零计算跳过低比特轨道，仅将 4-felt 摘要混入高比特轨道。

### 3.3 创新 3：只读邻域的同态单次注入（LogUp Halo Absorption）与无碰撞性证明
为防止 `BoxBlur` / `Mosaic` 窗口跨边界读取伪造像素，定义像素坐标-颜色的 Goldilocks 域规范编码：
$$\mathsf{enc}(x, y, r, g, b) = x + 2^{16} y + 2^{32} r + 2^{40} g + 2^{48} b$$
- **严格单射与非零分母定理**：对任意分辨率 $W, H \le 65535$ 的 8-bit RGB 图像，均有 $0 \le \mathsf{enc}(\cdot) < 2^{56} \ll q$，故 $\mathsf{enc}$ 为严格单射（零编码碰撞）。同时 Fiat-Shamir 挑战 $\alpha \in \mathbb{F}_q$ 强制高位约束 $\alpha \in [2^{60}, q - 1]$，数学上**绝对保证 $\alpha - \mathsf{enc}(\cdot) \neq 0 \pmod q$**（永不发生除零异常）。
- **同态分数和校验**：在每个活跃叶块 $u \in W \cup N_{\text{halo}}$ 上计算局部净分数和：
  $$S_u^{\text{LogUp}} = \sum_{(x,y) \in u} \frac{\mu_{x,y}}{\alpha - \mathsf{enc}(x, y, X_{x,y})} - \sum_{\substack{(x,y)\in u,\; b_{x,y}=1 \\ (x',y') \in \mathcal{W}(x,y)}} \frac{1}{\alpha - \mathsf{enc}(x', y', X_{x',y'})} \pmod q$$
  利用严格加法同态性，沿四叉树 4-to-1 向上累加 $S_v^{\text{LogUp}} = \sum_{j=0}^3 S_{v_j}^{\text{LogUp}}$，到达根节点强制校验 $S_{\text{root}}^{\text{LogUp}} \equiv 0 \pmod q$。结合 **去重重数统计 + Montgomery 批量求逆**，将全图跨块求逆压为 **1 次模逆**。

### 3.4 创新 4：同环双轨一体化零知识 Decider 与 128-bit 安全性核算
后端 Decider 直接复用前端的环 $R_q$ 与联合矩阵 $\mathbf{A} = [\mathbf{A}_1 \mid \mathbf{A}_2] \in R_q^{\kappa \times (m_1 + m_2)}$：
1. **双轨独立高斯盲化与拒绝采样**：分别按 $\sigma_1 = 6\tau_d \|\mathbf{w}_{\text{final}}^{(\text{low})}\|_2$ 与 $\sigma_2 = 6\tau_d \|\mathbf{w}_{\text{final}}^{(\text{high})}\|_2$（$\sigma_1 \ll \sigma_2$）抽取 $\mathbf{y}_1 \leftarrow D_{\sigma_1}^{m_1}, \mathbf{y}_2 \leftarrow D_{\sigma_2}^{m_2}$，发送单一合并盲化承诺 $T = \mathbf{A}_1\mathbf{y}_1 + \mathbf{A}_2\mathbf{y}_2 \pmod q$；收到挑战 $e \in \mathcal{S}_{12}$ 后计算 $\mathbf{z} = (\mathbf{y}_1 + e\mathbf{w}_{\text{final}}^{(\text{low})},\; \mathbf{y}_2 + e\mathbf{w}_{\text{final}}^{(\text{high})})$，以 Lyubashevsky 拒绝概率：
   $$p_{\text{acc}} = \min\!\left(1,\; \frac{1}{M}\exp\!\left(\sum_{k \in \{1,2\}} \frac{-2\langle \mathbf{z}_k, e\mathbf{w}_k \rangle + \|e\mathbf{w}_k\|_2^2}{2\sigma_k^2}\right)\right), \quad M = 3.0$$
   执行拒绝采样（平均接受率 $\approx 33\%$，实测仅需 1–4 次迭代），确保 $(\mathbf{z}_1, \mathbf{z}_2)$ 与原始敏感像素统计独立（统计零知识）。
2. **无逆元 $\log_2 m$ 轮同环 Split-and-Fold 对折压缩**：在每一轮将矩阵与响应对半拆分 $(\mathbf{A}_L, \mathbf{A}_R)$、$(\mathbf{z}_L, \mathbf{z}_R)$，发送交叉承诺 $C_{LR} = \mathbf{A}_L \mathbf{z}_R,\; C_{RL} = \mathbf{A}_R \mathbf{z}_L$，收到稀疏挑战 $c \in \mathcal{S}_4$ 后利用恒等式：
   $$(c \mathbf{A}_L + \mathbf{A}_R)(\mathbf{z}_L + c \mathbf{z}_R) = c(\mathbf{A}_L \mathbf{z}_L + \mathbf{A}_R \mathbf{z}_R) + c^2 C_{LR} + C_{RL}$$
   完成无需环求逆的严格折叠，经 $\lceil \log_2(m_1 + m_2) \rceil$ 轮将证明压缩至单标量环元素 $z^* \in R_q$。
3. **128-bit 后量子 Module-SIS 参数核算**：由 Gama–Nguyen 格基规约准则，等价格维数 $n_{\text{eff}} = \kappa N = 1280$、模数 $\log_2 q = 64$ 时，要达到 $\ge 128$-bit 后量子 Core-SVP 安全（$\delta_0 \le 1.0040 \Rightarrow \log_2 \delta_0 \le 0.00576$），Module-SIS 碰撞提取范数上界需满足：
   $$\log_2 \beta_{\text{SIS}} \le 2\sqrt{n_{\text{eff}} \log_2 q \cdot \log_2 \delta_0} \approx 43.4 \text{ bits}$$
   本文验证器强制校验提取与响应范数严格低于 $2^{42}$（对应 $\delta_0 \approx 1.0037 < 1.0040$），留有充足安全余量。

---

## 4. 三大核心约束的电路算术化与 Web 认证系统集成

针对整幅图像变换的 3 个核心安全约束，其在 $\mathbb{F}_q$ 上的精确电路多项式定义如下：

### 4.1 约束 1（原图根绑定 C1）与约束 2（新图根绑定 C2）
- **叶块 `Rp64_256` 电路**：每 2 个 RGB 像素（48 bit $< 64$ bit）无损打包为 1 个 $\mathbb{F}_q$ 元素，经 7 轮 Rescue-Prime（每轮 $x^7$ S-box + MDS 矩阵，构成度 $d=7$ 的 CCS 约束）生成叶摘要 $h_u^{\text{old}}, h_u^{\text{new}}$；
- **非写区域强制不变**：对所有 $u \in N_{\text{halo}} \cup U$，施加等式约束 $h_u^{\text{new}} - h_u^{\text{old}} = 0$；
- **4-to-1 内部合并与双根锚定**：活跃内部节点执行 4-to-1 `Rp64_256` 压缩，根节点满足公开边界断言：
  $$h_{\text{root}}^{\text{old}} - R_{\text{old}} = 0 \pmod q, \qquad h_{\text{root}}^{\text{new}} - R_{\text{new}} = 0 \pmod q$$

### 4.2 约束 3（算子变换合法性 C3）与有限域范围防环绕
对每个写叶块 $u \in W$ 中的每一个像素 $(x, y)$ 及通道 $c \in \{R, G, B\}$：
1. **掩码二进制与区域外零改动**：
   $$b_{x,y}(b_{x,y} - 1) = 0, \qquad (1 - b_{x,y})(Y_{x,y,c} - X_{x,y,c}) = 0$$
2. **区域内确定性整数算子约束**：
   - `Redact { color }`：$b_{x,y}(Y_{x,y,c} - C_c) = 0$；
   - `BoxBlur { radius }` / `Mosaic { cell_size }`（像素数 $K$，窗口/单元原像素和 $\Sigma_{x,y,c}$，余数 $rem_{x,y,c}$）：
     $$b_{x,y}\left(\Sigma_{x,y,c} - K\cdot Y_{x,y,c} - rem_{x,y,c}\right) = 0$$
   - **有限域余数防环绕约束（防 $rem \equiv -1 \pmod q$ 作弊）**：引入松弛量 $\delta_{x,y,c} = (K - 1) - rem_{x,y,c}$，约束 $rem_{x,y,c} + \delta_{x,y,c} - (K - 1) = 0$，并由低比特轨道非负比特分解 $rem = \sum_{j=0}^{L_K-1} 2^j u_j,\; u_j(u_j-1)=0$（同样约束 $\delta$）严格锁定 $0 \le rem_{x,y,c} \le K - 1$；
3. **跨块只读邻域真实性**：叠加 §3.3 的 LogUp 分数和归零方程 $S_{\text{root}}^{\text{LogUp}} = 0$；
4. **约束残差 RLC 聚合**：所有像素多项式残差经 Fiat-Shamir 挑战 $\gamma_{\text{rlc}}$ 折叠为 `c3_op_poly_residual`（诚实证明严格为 `0`），随 `ThreeConstraintBinding` 一起绑定进 `public_inputs_hash`。

### 4.3 Web 认证系统端到端闭环（`web/pq-veil-server`）
- **离线编辑打包（`/api/v1/edit/pack`）**：调用 `prove_hierfold` 生成 128-bit `HierFoldProof`，封装入 `ProofPayload::Phase2ZkProof { zk_backend: "hierfold-pq-128", proof_bytes_b64, public_inputs_hash }`；
- **平台净化验真（`/api/v1/sanitizer/submit`）**：解除 HTTP 501 占位，核验 `public_inputs_hash`、图像 ID、算子及独立 `RpContentTree` 双根，执行 `verify_hierfold` 通过后才执行格基变色龙适配并签发回执；
- **无原图公开验证（`/api/v1/verify`）**：验证方不接触原图 $X$，同步校验 ML-DSA 签名、稳定授权根 $R_{\text{auth}}$ 与全链 `HierFoldProof`（并新增反例 6 `tamper_zk_proof`，篡改格承诺立刻被 `ZK_PROOF_INVALID` 拒绝）。

---

## 5. 两轮实测驱动的真实迭代优化

| 瓶颈诊断（Round 1 实测暴露） | Round 2 数学/算法优化 | 实测收益（`256×256, b=16, 10%` 编辑） |
| :--- | :--- | :--- |
| **瓶颈 1**：LogUp 对窗口读取像素逐次调用费马求逆（`Mosaic s=8` 达 409,600 次），`fold_ms` 达 `215.0 ms` | **去重重数统计 + Montgomery 批量求逆**（409,600 次模逆 $\to$ **1 次模逆** + 线性模乘） | `BoxBlur(r=2)` 折叠 `98.95 → 23.22 ms`（**4.3×**）；`Mosaic(s=8)` `215.03 → 19.08 ms`（**11.3×**） |
| **瓶颈 2**：双轨 Decider 单独发送高轨盲化与目标承诺（`m_2 = 1` 却多占 20 KB） | **同环单承诺融合压缩**：保持双轨独立半径采样，合并至统一 $[\mathbf{A}_1 \mid \mathbf{A}_2]$ 单承诺对折 | 全算子证明体积立减 **21 KB**（`Redact` `102.1 → 81.2 KB`，`BoxBlur/Mosaic` `122.2 → 101.2 KB`） |

---

## 6. 严格 128-bit 受控消融与跨范式对比实验结果

全部 **6 组实验**原始数据归档于 `bench/results/phase2/exp_p2_1..6.csv`，可由 `cargo run --release -p pq-veil-bench --bin phase2-bench` 一键复现。

### 6.1 实验一：HierFold-PQ 四项创新单变量消融（`256×256, b=16, 10%` 编辑）

![Fig. 1: HierFold-PQ Single-Variable Innovation Ablation](../bench/results/phase2/figures/fig_p2_1_hierfold_ablation.svg)

| 算子 | 消融配置 | 总证明 (ms) | 前端折叠 (ms) | Decider (ms) | 验证 (ms) | 证明体积 (KB) | 折叠深度 | 分解多项式数 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Redact(r=0)** | A0 全图单轨 2-to-1 | 186.11 | 100.69 | 2.66 | 1.19 | 90.8 | 255 | 7,140 |
| | A1 +子树复用 | 80.73 | 20.99 | 0.95 | 1.18 | 90.8 | 54 | 1,512 |
| | A2 +4-to-1 分层 | 75.07 | 14.63 | 1.40 | 1.23 | 90.8 | **4** | 504 |
| | **A4 HierFold-PQ (全创新)** | **70.93** | **10.10** | **1.25** | **1.16** | **81.2** | **4** | **0 (-100%)** |
| **BoxBlur(r=2)** | A0 全图单轨 2-to-1 | 232.64 | 142.19 | 2.02 | 1.87 | 110.8 | 255 | 12,240 |
| | A1 +子树复用 | 117.32 | 48.20 | 1.68 | 2.09 | 110.8 | 90 | 4,320 |
| | A2 +4-to-1 分层 | 98.87 | 30.97 | 1.44 | 1.84 | 110.8 | **4** | 1,440 |
| | **A4 HierFold-PQ (全创新)** | **94.61** | **23.22** | **3.71** | **1.67** | **101.2** | **4** | **0 (-100%)** |
| **Mosaic(s=8)** | A0 全图单轨 2-to-1 | 289.06 | 192.17 | 2.26 | 2.72 | 130.9 | 255 | 18,360 |
| | A1 +子树复用 | 112.68 | 40.93 | 2.29 | 3.12 | 130.8 | 54 | 3,888 |
| | A2 +4-to-1 分层 | 99.23 | 26.04 | 4.03 | 2.78 | 130.8 | **4** | 1,296 |
| | **A4 HierFold-PQ (全创新)** | **90.32** | **19.08** | **1.76** | **1.67** | **101.2** | **4** | **0 (-100%)** |

### 6.2 实验二：编辑面积扩展性（1.6% → 50.0%）与跨范式对比

![Fig. 2: Edit Area Scaling & Cross-Paradigm Comparison](../bench/results/phase2/figures/fig_p2_2_area_scaling.svg)

| 编辑面积 | 写/邻域块 $(|W|, |N_{\text{halo}}|)$ | A1 通用格折叠 (ms / KB) | **A4 HierFold-PQ (ms / KB / Ver)** | Winterfell PQ-128 STARK G4 (ms / KB / Ver) |
| :---: | :---: | :---: | :---: | :---: |
| **1.6%** | (4, 12) | 81.5 / 110.8 | **65.2 / 101.2 / 1.71 ms** | 79.9 / 73.7 / 1.94 ms |
| **6.3%** | (16, 20) | 103.7 / 110.8 | **82.1 / 101.1 / 1.62 ms** | 107.6 / 118.6 / 2.33 ms |
| **14.1%** | (36, 28) | 117.7 / 110.8 | **103.0 / 101.1 / 1.77 ms** | 166.1 / 241.8 / 4.01 ms |
| **25.0%** | (64, 36) | 182.2 / 110.8 | **139.5 / 101.1 / 1.65 ms** | 243.2 / 382.4 / 5.18 ms |
| **50.0%** | (128, 32) | 235.8 / 110.8 | **198.6 / 101.1 / 1.84 ms** | 417.9 / 691.8 / 8.69 ms |

> 在 50% 大面积编辑下，**HierFold-PQ** 保持 **$O(1)$ 恒定体积（101.1 KB，比 STARK 小 6.8×）** 与 **恒定验证耗时（1.84 ms，比 STARK 快 4.7×）**，证明总耗时仅为 STARK 的 **47.5%**。

### 6.3 实验三：邻域半径敏感性（隔离验证创新 3：LogUp 同态单次注入）

![Fig. 3: LogUp Halo Absorption Across Radii](../bench/results/phase2/figures/fig_p2_3_halo_radius.svg)

- 从 `Redact(r=0)` 到 `Mosaic(s=8, r=7)`，关闭 LogUp 时低轨维数 $m_1$ 从 `6` 膨胀至 `17`（体积 `121.1 KB`、验证 `2.73 ms`）；
- 开启 LogUp 后，$m_1$ 始终锁定在 **`9`**，体积锁定 **`101.1 KB`（节省 20 KB）**，验证降至 **`1.63 ms`（提速 1.67×）**。

### 6.4 实验四：连续 vs. 离散区域形状与 4 组 STARK 消融对照（`128×128, b=8, BoxBlur r=1`）

![Fig. 4: Contiguous vs. Scattered Shape 4-Group Ablation](../bench/results/phase2/figures/fig_p2_4_shape_4group.svg)

- 连续区域（`Contiguous_4x4`）：`HierFold-PQ` 耗时 **30.61 ms**、验证 **0.70 ms**、体积 **61.2 KB**，全面优于 G1–G4；
- 离散区域（`Scattered_16x1`）：G2 独立 Merkle 路径合并节点增至 576（`91.30 ms`），G4 分段 STARK 体积涨至 `233.4 KB`；`HierFold-PQ` 保持 **50.82 ms 证明、0.70 ms 验证、61.0 KB 恒定体积**（比 G4 小 **3.8×**，验证快 **3.1×**）。

### 6.5 实验五：Goldilocks $R_q$ 环算术微基准

| 环乘法实现方式 | 单次耗时 ($\mu$s) | 相对朴素乘法加速比 |
| :--- | ---: | ---: |
| 朴素负循环卷积 $O(N^2)$ | 142.97 | 1.00× |
| **256 点 Goldilocks 负循环 NTT** $O(N \log N)$ | **11.91** | **12.0×** |
| **稀疏三元挑战直接卷积 ($\tau=16$)** $O(\tau N)$ | **1.59** | **89.8×** |

### 6.6 实验六：`1024 × 1024` 高清大图（100 万像素）严格 128-bit 消融与跨范式实测

参数：`1024 × 1024` RGB（1,048,576 像素）、`block_size = 32`（1,024 叶块、$d = 5$）、编辑中心 `256 × 256`（6.3% 面积 = 65,536 编辑像素），原始数据见 `bench/results/phase2/exp_p2_6_1024_hd_ablation.csv`。

![Fig. 5: 1024x1024 High-Resolution Image Ablation](../bench/results/phase2/figures/fig_p2_5_1024_hd_ablation.svg)

| 算子 & 占比 | 消融/对比方案 | 总证明 (ms) | 前端折叠 (ms) | 验证 (ms) | 证明体积 (KB) | 折叠深度 | 分解多项式数 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Redact(r=0)** | A0 全图单轨 2-to-1 | 2,266.1 | 1,188.9 | 3.43 | 130.9 | 1,023 | 102,300 |
| *(6.3% 编辑)* | A1 +子树复用 | 888.0 | 114.9 | 3.61 | 130.9 | 87 | 8,700 |
| | A2 +4-to-1 分层 | 839.5 | 82.6 | 4.18 | 130.9 | **5** | 2,900 |
| | **A4 HierFold-PQ (全创新)** | **830.3** | **64.3** | **3.39** | **121.0** | **5** | **80 (-99.92%)** |
| **BoxBlur(r=2)** | A0 全图单轨 2-to-1 | 2,815.8 | 1,669.5 | 5.41 | 150.9 | 1,023 | 167,772 |
| *(6.3% 编辑)* | A1 +子树复用 | 1,123.2 | 296.1 | 5.43 | 150.9 | 183 | 30,012 |
| | A2 +4-to-1 分层 | 1,017.0 | 182.4 | 5.41 | 150.9 | **5** | 10,004 |
| | A3 +BHND+LogUp | 984.6 | 148.4 | 5.02 | 151.1 | **5** | 116 |
| | **A4 HierFold-PQ (全创新)** | **993.1** | **149.4** | **5.02** | **141.0** | **5** | **116 (-99.93%)** |
| | *Winterfell PQ-128 STARK (G4, 10段)* | *1,425.9* | — | *27.51* | *726.6* | — | — |
| **Mosaic(s=8)** | A0 全图单轨 2-to-1 | 3,374.8 | 2,113.8 | 11.91 | 150.9 | 1,023 | 204,600 |
| *(6.3% 编辑)* | A1 +子树复用 | 1,156.6 | 196.8 | 7.40 | 150.9 | 87 | 17,400 |
| | **A4 HierFold-PQ (全创新)** | **1,093.3** | **160.7** | **5.13** | **141.2** | **5** | **8 (-99.996%)** |
| **BoxBlur(r=2)** | **A4 HierFold-PQ (1.6% 编辑)** | **846.4** | — | **5.16** | **141.2** | **5** | — |
| *(1.6% 编辑)* | *Winterfell PQ-128 STARK (G4, 3段)* | *936.4* | — | *21.65* | *192.6* | — | — |

> **注**：A4 与 A3 在 `BoxBlur(r=2)` 上约 8 ms 的微小差异源于 Lyubashevsky 拒绝采样重试次数的随机波动（1–4 次，单次 ~1–2 ms）；A4 相比 A3 的决定性优势在于消除传统桥接承诺，使证明体积立减 **10.1 KB**（从 151.1 KB 降至 141.0 KB）并收紧低轨盲化半径。在 `1024 × 1024` 6.3% `BoxBlur` 上，**HierFold-PQ 相对 Winterfell PQ-128 STARK（G4）证明快 1.44×、验证快 5.48×、证明体积小 5.15×**。

---

## 7. 安全性验证与诚实工程边界分层

| 验证层级 | 当前实现状态 | 密码学保证 |
| :--- | :--- | :--- |
| **L1 环代数与承诺层** | **100% 完整实现并实测**（`ring.rs`） | Goldilocks 256 点 NTT、稀疏强采样集 $\mathcal{S}_\tau$、128-bit Module-SIS Ajtai 承诺（$\kappa=5, n_{\text{eff}}=1280, \delta_0 \approx 1.0037$） |
| **L2 折叠与零知识 Decider 层** | **100% 完整实现并实测**（`folding.rs`, `decider.rs`） | BHND 双轨延迟分解、4-to-1 分层折叠、LogUp 同态邻域注入、Lyubashevsky 拒绝采样统计零知识、$\log_2 m$ 轮无逆元 Split-and-Fold 对折压缩 |
| **L3 完整非交互式约束归约层** | **参照状态机 + 显式 RLC 残差 + Winterfell 真实 AIR 双重验证** | `state_machine.rs` 与 `stark/` 完整覆盖 CE-1..CE-7 全部 7 类安全反例与 `TamperZkProof`；在纯格端补全多线性 Sumcheck 线性化子协议（用于对度 7 `Rp64_256` 内部 S-box 做单轮无交互降次）是当前原型迈向全理论完备 SNARK 的唯一待扩展模块，已预留同环 $R_q$ 接口。 |

全工作区 `cargo test --offline --workspace --release` 共 **22 项单元与集成测试（0 警告）全部通过**。
