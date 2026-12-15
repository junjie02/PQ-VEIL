# 面向图像局部编辑的后量子区域授权与双根协同认证方法（PQ-VEIL 阶段一技术与实验报告）

> **摘要**：针对生成式人工智能背景下图像合规脱敏与来源可信性难以兼顾的问题，传统数字签名在合法局部编辑后即失效，而现有经典图像编辑授权方案依赖数论困难假设且缺乏抗量子安全性，通用后量子可净化签名又难以直接表达图像的二维像素级边界与连续编辑版本关系。为此，本文提出一种面向图像局部编辑的后量子区域授权方法 **PQ-VEIL**。该方法在固定等深四叉树布局上融合块级完整子树与像素级边界掩码（`BoundaryMask`），结合 NIST FIPS 204 标准签名算法 **ML-DSA-65** 与基于 **Module-SIS MP12 标签格陷门**的带上下文格基变色龙哈希（Module-SIS Tagged MP12-LCH），在同一四叉树拓扑上协同维护**稳定授权根** $R_{\text{auth}}$ 与**具体内容根** $R_{\text{content}}$；并通过四方职责分离与四字段事务绑定（`img_id`、`layout_hash`、`policy_id`、`content_root`），支持原始签名者无须逐次参与的多编辑者连续合规编辑。理论分析证明了方案在 ML-DSA 强不可伪造性、$\text{M-SIS}_{d,w,q,2\beta}$ 困难假设与哈希抗碰撞性下的不可伪造性、结构不可变性与抗跨图像/跨位置/跨请求复用性，并给出内部节点展开复杂度上界 $O(t[1+\log_4(n/t)])$。在 Apple M2 平台上基于 Rust 完成了核心引擎与交互式 Web 原型实现，并在统一严格 ≥ 128-bit 后量子模块格安全参数（$N=256, d=2 \Rightarrow n_{\text{eff}}=512, q=2^{22}, \delta_0 \approx 1.0028, \text{pk}=69.0\text{ KB}$）下开展了 5 组控制变量实验。结果表明：10 类安全攻击反例拒绝率达 **100%**；连续区域编辑相对独立路径可节省 **93.05%** 内部哈希；连续 50 次合规编辑后 $R_{\text{auth}}$ 恒定不变且随机量体积与欧氏范数零膨胀，轻量化来源与不可变区验证保持严格 $O(1)$ 复杂度（`~7.9 ms` / `100.5 KB`），相比完整证据链回溯提速 **3.9 倍**、节省 **98.1%** 传输材料；与同原语一维线性分块基线相比，四叉树双根仅引入 **+1.5% 签发与 +4.1% 验证**的极微边际开销。
>
> **关键词**：后量子密码；图像编辑授权；格基变色龙哈希；四叉树；双根认证；可净化签名

---

## 1. 引言与主要创新点

在新闻发布、医疗影像脱敏、司法取证和商业版权流转中，图像往往需要在保持权威来源可核验的前提下，由指定主体对局部敏感区域执行合规编辑（如人脸模糊、车牌马赛克、隐私字段遮挡）。传统数字签名（包括后量子标准签名 ML-DSA）要求消息逐比特不变，任何合法局部编辑都会破坏签名；而被动数字媒体取证仅能给出统计概率判断，无法替代密码学层面的主体身份与授权核验。

现有可验证图像编辑与可净化签名研究仍存在三方面不足：
1. **经典假设缺乏抗量子性**：如 PhotoProof [2]、VILS [3]、Xu 等 [4] 与陈海霞等 [5] 依赖双线性映射或离散对数/RSA 假设，在量子计算威胁下安全性难以延续。
2. **一维后量子可净化签名难以适配二维图像空间**：如 Li 与 Liu [15]、Clermont 等 [16]、赵勇等 [17] 主要面向一维消息块或抽象文档，缺乏对二维空间连续区域、叶块内部像素级边界以及多编辑者差异化操作参数的精细表达。
3. **单一认证根无法同时兼顾“授权保持”与“版本唯一绑定”**：仅维护稳定变色龙根虽可支持免原签名者二次编辑，却无法唯一锚定某次编辑前后的具体图像版本（容易导致替图或拼接攻击），也不便于后续衔接隐私保护零知识证明；而仅采用向量/聚合承诺配合历史证据链，又缺乏结构级不可变性且来源核验复杂度随编辑次数线性增长。

针对上述问题，本文提出 **PQ-VEIL（Post-Quantum Verifiable Editing for Image Local-regions）** 阶段一区域授权方法，主要创新点如下：
1. **二维四叉树与像素级边界掩码融合的细粒度空间授权**：以固定路径编码的等深四叉树组织图像，通过完整子树压缩连续授权区域，通过块内 `BoundaryMask` 精确区分边界叶块中的可编辑像素与只读保护像素，并支持同一图像上多编辑者的分区操作与参数上限策略。
2. **同拓扑双类认证根（$R_{\text{auth}}$ + $R_{\text{content}}$）协同认证机制**：在同一四叉树布局上并行维护稳定授权根 $R_{\text{auth}}$（不可编辑叶块走普通哈希、可编辑叶块走带标签格基变色龙哈希）与具体内容根 $R_{\text{content}}$（全量普通哈希）。前者以密码学结构强制保护不可编辑区并支持 $O(1)$ 来源保持，后者唯一绑定每次编辑前后的旧图与新图，并为后续研究内容二的零知识编辑证明提供确定性输入锚点。
3. **四方职责分离与四字段强事务绑定协议**：结合 NIST FIPS 204 `ML-DSA-65` 原生 `context` 域分离与 MP12 标签格陷门，将 `img_id / layout_hash / policy_id / content_root` 贯穿来源凭证、离线编辑申请、叶块变色龙标签与净化回执，抵御跨图像、跨位置、跨请求复用及链内重放，同时实现连续多次编辑的随机量零膨胀。

---

## 2. 同类工作与技术路线对比

表 1 从抗量子性、免原签名者多次编辑、空间授权粒度、多编辑者策略、双态版本绑定、结构级防服务作恶及与零知识证明（ZKP）的衔接能力等维度，将 PQ-VEIL 与代表性同类方案进行系统对比。

| 方案 | 底层安全假设 | 抗量子 | 免原签名者多次编辑 | 空间授权粒度 | 多编辑者策略 | 双根版本绑定（防替图） | 结构级不可变性 | 连续编辑零膨胀 | ZKP 衔接友好度 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 纯 ML-DSA-65 [20] | Module-LWE / SIS | ✓ | ✗ | 整图 | ✗ | 仅单版本 | ✓ | — | 低 |
| PhotoProof [2] | 经典 SNARK / 签名 | ✗ | ✓ | 整图变换 | ✗ | 依赖证明链 | ✗ | ✓ | 高 |
| VILS [3] | 经典密码 + 枚举 | ✗ | 受限（预枚举） | 预设候选结果 | 部分 | 仅候选成员 | ✗ | — | 中 |
| Xu et al. [4] | 经典 CH + 签名 | ✗ | ✓ | 块级 | ✗ | ✗（仅稳定根） | ✓ | ✓ | 低 |
| 陈海霞等 [5] | 双线性映射 | ✗ | ✓ | 区域级 | 部分 | 部分 | 部分 | ✓ | 低 |
| Li & Liu [15] | 格基 SIS (Tagged LCH) | ✓ | ✓ | 一维块级 | ✗ | ✗ | ✓ | ✓ | 低 |
| Clermont et al. [16] | 格基可净化签名 | ✓ | ✓ | 一维消息块 | 部分 | ✗ | ✓ | ✓ | 低 |
| 格基向量/聚合承诺 [23–25] | 格基 SIS / 聚合假设 | ✓ | ✗（修改必变根） | 位置向量 | ✗ | 仅依赖证据链 | ✗ | 需维护更新提示 | 较低（开口入电路重） |
| **PQ-VEIL（本文）** | **ML-DSA + MP12 SIS** | **✓** | **✓** | **二维四叉树 + 像素级掩码** | **✓** | **✓（$R_{\text{auth}} + R_{\text{content}}$）** | **✓** | **✓（实测 50 次恒定）** | **高（内容根轻量哈希）** |

---

## 3. 系统模型与安全目标

### 3.1 四方角色与交互流程

PQ-VEIL 将图像发布与受控编辑流程划分为四类职责分离的实体（由平台 CA 统一签发 ML-DSA-65 身份证书 `IdentityRecord`）：
1. **原始授权者（Issuer）**：持有原图与签名私钥 `sk_issuer`，划定四叉树布局与多编辑者区域策略 `RegionPolicy`，计算初始双根 $(R_{\text{orig}}, R_{\text{auth}})$ 并签发来源授权凭证 `AuthCert`。
2. **编辑者（Editor，离线端）**：持有离线私钥 `sk_editor`，在本地对授权子区域执行确定性整数像素算子，计算编辑前后内容根 $(R_{\text{old}}, R_{\text{new}})$，签发编辑申请 `EditRequest` 并打包为版本化提交包 `VersionedEditBundle`。
3. **编辑服务/净化者（Sanitizer，平台端）**：持有格基变色龙哈希陷门私钥 `sk_ch` 与回执签名私钥 `sk_san`；核验身份证书链、编辑者权限子集、像素边界与操作合法性，利用 `sk_ch` 对受影响叶块执行格基适配以维持 $R_{\text{auth}}$ 严格不变，并签发净化回执 `EditReceipt`。
4. **验证者（Verifier）**：仅需平台 CA 公钥及公开凭证，支持轻量化来源与不可变区验证（仅验 $R_{\text{auth}}$）与完整版本链验证（输出 `VerifiedOriginal`、`VerifiedEdited` 或 `IncompleteOrInvalid` 三类判定）。

```mermaid
sequenceDiagram
    participant CA as 平台身份中心 (CA)
    participant I as 原始授权者 (Issuer)
    participant E as 离线编辑者 (Editor)
    participant S as 平台净化服务 (Sanitizer)
    participant V as 独立验证者 (Verifier)

    CA-->>I: 签发 ML-DSA-65 身份证书 (Issuer)
    CA-->>E: 签发 ML-DSA-65 身份证书与离线私钥 (Editor)
    CA-->>S: 签发 ML-DSA-65 身份证书 (Sanitizer)

    I->>I: 四叉树分块 + 边界掩码 + 构造双根 (R_orig, R_auth)
    I->>S: 发布来源授权凭证 AuthCert + 初始随机量表

    E->>E: 离线确定性编辑 + 签发 EditRequest + 打包 EditBundle
    E->>S: 上传 VersionedEditBundle (含 ProofPayload 接口)
    S->>S: 核验身份/策略/边界 + MP12-LCH 适配维持 R_auth 不变
    S->>V: 发布新图像版本 + EditReceipt + 最新随机量

    V->>V: VerifyAuth: 核验双根、四字段绑定与版本链连续性
```

### 3.2 威胁模型与安全目标

假设平台 CA 与原始授权者可信；允许外部攻击者、恶意编辑者之间共谋，甚至允许**持有格基陷门 `sk_ch` 的净化服务被攻破或尝试越权修改不可编辑区域**。协议需满足以下 5 项安全目标：
- **不可伪造性（Unforgeability）**：无 `sk_issuer` / `sk_editor` / `sk_san` 时，无法伪造有效的 `AuthCert`、`EditRequest` 或 `EditReceipt`。
- **结构不可变性（Structural Immutability）**：即便掌握陷门 `sk_ch`，也无法在不改变稳定授权根 $R_{\text{auth}}$ 的前提下修改任意 `Immutable` 叶块中的哪怕 1 bit 像素。
- **像素级边界与策略合规性**：编辑者无法修改 `PartialEditable` 叶块内掩码为 `0` 的只读像素，无法跨编辑者越权修改他人区域，也无法超出允许的操作参数上限。
- **抗跨事务复用（Anti-Cross-Replay）**：无法将图像 A 的凭证/随机量套用于图像 B（跨图像），无法将路径 $\tau_i$ 的随机量替换至路径 $\tau_j$（跨位置），无法拼接不同请求的申请与回执或跳过中间版本（跨请求/断链）。
- **连续编辑稳定性（Zero-Inflation Adaptation）**：同一叶块连续适配多次后，$R_{\text{auth}}$ 保持恒定，且新生成的随机量长度与范数始终受控于常数上界 $\beta$，不随编辑次数累积膨胀。

---

## 4. PQ-VEIL 区域授权方案设计

### 4.1 图像规范化、等深四叉树与像素级边界掩码

输入图像首先规范化为无损确定性 8-bit RGB 矩阵 $(W, H)$，并按选定叶块边长 $b \in \{8, 16, 32, 64\}$ 零填充至正方形尺寸 $N = b \cdot 2^d$，其中树深 $d = \lceil \log_2(\max(W, H)/b) \rceil$，叶块总数 $n = 4^d$。
- **固定路径编码**：节点路径 $\tau \in \{0,1,2,3\}^\ell$ 与二维叶块坐标 $(b_x, b_y)$ 通过 Morton/Z-order 一一映射（`0=左上, 1=右上, 2=左下, 3=右下`），在结构上杜绝兄弟节点交换与错位攻击。
- **块级与像素级衔接**：每个叶块被分类为 `Immutable`、`FullEditable` 或 `PartialEditable(BoundaryMask)`。其中 `BoundaryMask` 为紧凑 $b \times b$ 位图（`1` 表示可编辑像素，`0` 表示只读保护像素），并支持将全可编辑子树向上压缩为单个子树根路径以减小策略体积。
- **多编辑者并集机制**：同一图像的 `RegionPolicy` 包含多条 `EditorRule = (editor_id, allowed_region, allowed_ops)`。全局稳定授权树对所有编辑者允许区域的**像素级并集**使用格基变色龙哈希，而在 `SanitizeEdit` 与 `VerifyAuth` 中按具体 `editor_id` 独立执行像素级子集包含检查与操作参数上限检查。

### 4.2 基于 MP12 标签格陷门的带上下文格基变色龙哈希

本文采用 Micciancio–Peikert（EUROCRYPT 2012, Section 5）标签格陷门与上下文标签绑定 [15, 16] 构造带标签格基变色龙哈希（Tagged MP12-LCH）。取 2 的幂模数 $q = 2^k$，定义二进制 Gadget 矩阵 $\mathbf{G} = \mathbf{I}_n \otimes [1, 2, \dots, 2^{k-1}] \in \mathbb{Z}_q^{n \times nk}$，总维度 $m = \bar{m} + nk$：

1. **密钥生成（`LchKeyGen`）**：均匀采样 $\bar{\mathbf{A}} \in \mathbb{Z}_q^{n \times \bar{m}}$，采样短陷门矩阵 $\mathbf{R} \in \{-1, 0, 1\}^{\bar{m} \times nk}$（分布 $P(-1)=P(1)=1/4, P(0)=1/2$），计算 $\mathbf{A}_0 = -\bar{\mathbf{A}}\mathbf{R} \bmod q$。公钥仅存储 $\text{pk}_{\text{ch}} = (\bar{\mathbf{A}}, \mathbf{A}_0)$，陷门私钥为 $\text{sk}_{\text{ch}} = \mathbf{R}$。
2. **标签派生与求值（`LchHash`）**：对可编辑叶块路径 $\tau_i$ 构造唯一上下文标签 $\text{tag}_i = H(\text{"PQVEIL:ch\_tag"} \parallel \text{img\_id} \parallel \text{policy\_id} \parallel \tau_i \parallel \text{mask\_hash}_i)$，派生 $\mathbb{Z}_{2^k}^*$ 中恒可逆的奇数标量 $h_{\text{tag}}$，定义该叶块专属格基矩阵：
   $$\mathbf{A}_{\text{tag}} = [\bar{\mathbf{A}} \mid \mathbf{A}_0 + h_{\text{tag}}\mathbf{G}] \bmod q$$
   将 $(\text{tag}_i, H(B_i))$ 经 SHA-256 计数器 XOF 映射为综合征 $\mathbf{u} \in \mathbb{Z}_q^n$；校验短随机量 $\|\mathbf{r}\|_2 \le \beta$ 后输出：
   $$\text{CH}(\text{pk}_{\text{ch}}, \text{tag}_i, H(B_i); \mathbf{r}) = \mathbf{A}_{\text{tag}}\mathbf{r} + \mathbf{u} \bmod q \in \mathbb{Z}_q^n$$
3. **重采样适配（`LchAdapt`）**：给定新叶块哈希 $H(B'_i)$，计算残差目标 $\mathbf{t} = \mathbf{h} - \mathbf{u}' \bmod q$。采样高斯扰动 $\mathbf{p} \leftarrow D_{\mathbb{Z}^m, \sigma_p}$，计算 $\mathbf{v} = h_{\text{tag}}^{-1}(\mathbf{t} - \mathbf{A}_{\text{tag}}\mathbf{p}) \bmod q$，对每个坐标调用 $O(k)$ 逐比特精确整数递推 `SampleG` 从陪集离散高斯 $D_{2\mathbb{Z}+c, s_G}$ 采样 $\mathbf{z} \in \mathbb{Z}^{nk}$ 满足 $\mathbf{G}\mathbf{z} \equiv \mathbf{v} \pmod q$，最终输出全新短向量：
   $$\mathbf{r}' = \mathbf{p} + \begin{bmatrix} \mathbf{R}\mathbf{z} \\ \mathbf{z} \end{bmatrix} \in \mathbb{Z}^m$$
   由 $\mathbf{A}_{\text{tag}}\begin{bmatrix}\mathbf{R}\\\mathbf{I}\end{bmatrix} \equiv h_{\text{tag}}\mathbf{G} \pmod q$，恒有 $\mathbf{A}_{\text{tag}}\mathbf{r}' + \mathbf{u}' \equiv \mathbf{h} \pmod q$，且 $\mathbf{r}'$ 为独立重采样所得，完全不随连续编辑次数累积膨胀。
4. **正式 ≥ 128-bit 模块格安全参数（`Module-SIS PQ-128`）**：在分圆多项式环 $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$（与 NIST ML-DSA [20] 同源）上取模块秩 $d = 2$（等价总格维度 $n_{\text{eff}} = d \cdot N = 512$）、$k = 22\ (q = 2^{22} = 4{,}194{,}304)$、$\bar{w} = 2$、$w = \bar{w} + dk = 46$（$m_{\text{eff}} = 11{,}776$），高斯参数 $s_G = 4.0, \sigma_p = 16.0$，设定 $\beta = 2\sqrt{\mathbb{E}[\|\mathbf{r}\|_2^2]} = 5{,}604.09$。此时 SIS 碰撞界 $2\beta = 11{,}208.2 \ll q$（$2\beta/q = 0.00267$，严格非平凡），按 Micciancio–Regev 界反解所需根埃尔米特因子 $\delta_0 \approx 1.0028 \ll 1.0045$，严格满足 **≥ 128-bit 经典与后量子安全**，且紧凑公钥仅 **`69.0 KB`**（相比 $n=384$ 标准矩阵 SIS 公钥 `10.1 MB` 缩小 **150 倍**，密钥生成从 `8.3 s` 降至 **`1.1 ms`**）。
5. **工程采样优化**：离散高斯拒绝采样采用“单次 `OsRng` 取 32 字节真随机熵 + 用户态 ChaCha12 CSPRNG”结构（NIST SP 800-90A 标准 DRBG 做法），消除循环内数十万次操作系统 `getrandom` 系统调用，在密码学等价前提下实现 `SignAuth` 提速 **~38×**、`SanitizeEdit` 提速 **~23×**。

### 4.3 同拓扑双类认证根与域分离构造

在同一四叉树上使用带显式长度前缀与域分离标签的 SHA-256 构造两棵认证树：
- **具体内容根 $R_{\text{content}}$**：
  - 叶节点：$h_{\text{content}}(\tau_i) = H(\text{"PQVEIL:leaf\_content"} \parallel \text{img\_id} \parallel \tau_i \parallel B_i)$；
  - 内部节点：$h_v = H(\text{"PQVEIL:node\_content"} \parallel \tau_v \parallel h_{v_0} \parallel h_{v_1} \parallel h_{v_2} \parallel h_{v_3})$。
- **稳定授权根 $R_{\text{auth}}$**：
  - 不可编辑叶块：$h_{\text{auth}}(\tau_i) = H(\text{"PQVEIL:leaf\_auth\_fixed"} \parallel \text{ctx}_i \parallel H(B_i))$；
  - 可编辑叶块：$h_{\text{auth}}(\tau_i) = H(\text{"PQVEIL:leaf\_auth\_ch"} \parallel \text{ctx}_i \parallel \text{CH}(\text{pk}_{\text{ch}}, \text{tag}_i, H(B_i); \mathbf{r}_i))$，其中 $\text{ctx}_i = H(\text{"PQVEIL:leaf\_ctx"} \parallel \text{img\_id} \parallel \text{policy\_id} \parallel \tau_i \parallel \text{mask\_hash}_i)$；
  - 内部节点按同样固定子次序聚合得 $R_{\text{auth}}$。

### 4.4 四字段事务绑定与向后兼容系统架构

协议在 `AuthCert`、`EditRequest`、`EditReceipt` 之间强制校验 **4 个固定公共绑定字段**：`img_id`、`layout_hash`、`policy_id` 以及版本内容根（$R_{\text{orig}}, R_{\text{old}}, R_{\text{new}}$），所有 ML-DSA-65 签名均使用原生 FIPS 204 `context` 域分离与确定性二进制长度前缀编码。同时，在平台接口层采用版本号信封（`schema_version: "1.0"`）：
- `VersionedEditBundle.proof_payload` 预留了 `Phase2ZkProof { zk_backend, proof_bytes_b64, public_inputs_hash }` 变体（阶段一采用 Fail-Closed 策略拦截未启用的 ZKP 声明）；
- `VerifyRequest.verify_mode` 预留了 `CachedIncremental` 变体，确保后续研究内容二与研究内容三无缝集成。

---

## 5. 理论分析

### 5.1 正确性与稳定根不变性

- **命题 1（稳定根不变性）**：若一次编辑仅修改了 `union_region` 内的可编辑叶块集合 $W$，且净化者对每个 $i \in W$ 调用 `LchAdapt` 得到满足 $\|\mathbf{r}'_i\|_2 \le \beta$ 的新随机量，则由适配等式 $\mathbf{A}_{\text{tag}_i}\mathbf{r}'_i + \mathbf{u}'_i \equiv \mathbf{h}_i \pmod q$ 可知，所有可编辑叶块外层摘要 $h_{\text{auth}}(\tau_i)$ 保持不变；同时 $W$ 之外所有不可编辑叶块像素未变，故自叶至根的各级内部摘要均不变，$R'_{\text{auth}} = R_{\text{auth}}$ 严格成立。

### 5.2 安全性归约分析

1. **来源与回执不可伪造性**：直接归约至 NIST FIPS 204 **ML-DSA-65 的强不可伪造性（SUF-CMA）**。由于身份证书、来源凭证、编辑申请与净化回执分别使用互不重叠的 FIPS 204 `context` 字符串与长度前缀二进制编码，任何跨消息类型的签名重放均以压倒性概率失败。
2. **结构不可变性**：设攻击者（即便掌握 $\text{sk}_{\text{ch}}$）修改了某个 `Immutable` 叶块 $B_i \neq B'_i$ 却仍维持 $R'_{\text{auth}} = R_{\text{auth}}$。由于该叶块不经过变色龙哈希，且四叉树路径与子次序固定，沿叶到根必存在某一层找到普通哈希 $H$ 的显式碰撞，与 SHA-256 抗碰撞性矛盾。
3. **无陷门抗篡改与抗跨位置/跨图像复用**：
   - 若无陷门攻击者修改可编辑叶块 $B_i \to B'_i$ 并伪造短随机量 $\mathbf{r}'_i$（$\|\mathbf{r}'_i\|_2 \le \beta$）使得 $h_{\text{auth}}(\tau_i)$ 不变，则必有 $\mathbf{A}_{\text{tag}_i}(\mathbf{r}_i - \mathbf{r}'_i) \equiv \mathbf{u}'_i - \mathbf{u}_i \pmod q$，其中 $\|\mathbf{r}_i - \mathbf{r}'_i\|_2 \le 2\beta \ll q$，直接构造出 $\text{SIS}_{n,m,q,2\beta}$ 的非平凡短解；
   - 不同图像（`img_id` 不同）或不同叶块位置（$\tau_i \neq \tau_j$）对应不同的外层上下文 $\text{ctx}_i$ 与不同的代数格基矩阵 $\mathbf{A}_{\text{tag}_i} \neq \mathbf{A}_{\text{tag}_j}$，故跨图像、跨位置替换随机量必然破坏 $R_{\text{auth}}$。
4. **抗跨请求拼接与断链**：`EditReceipt` 签名覆盖 `(receipt_id, req_id, img_id, layout_hash, policy_id, R_auth, R_old, R_new, adapted_randomness)`，且 `VerifyAuth` 强制校验版本链首尾相接（$R_{\text{orig}} \to R_1 \to \dots \to R_{\text{curr}}$）与链内 `req_id / receipt_id` 唯一性，彻底阻断跨请求拼接、跳步断链与链内重放。
5. **连续编辑安全性边界**：在单把陷门需支持超大规模（$O(m^2)$ 以上）连续适配的理论强模型下，可在 `KeyGen` 阶段通过标准 MP12 离线协方差补偿 $\Sigma_p = s^2\mathbf{I}_m - s_G^2\begin{bmatrix}\mathbf{R}\\\mathbf{I}\end{bmatrix}\begin{bmatrix}\mathbf{R}^T & \mathbf{I}\end{bmatrix}$ 消除采样协方差相关性；实际部署中结合按策略/图像轮换陷门，构成纵深防御。

### 5.3 时空复杂度分析与格基向量承诺对比

设等深四叉树深度为 $d$，叶块总数 $n = 4^d$，一次编辑涉及写入叶块数 $k = |W|$、只读邻域叶块数 $b = |N|$，令 $t = k + b$。由于同一层的展开节点互不重叠且每个节点至少覆盖一个受影响叶块，第 $\ell$ 层至多展开 $\min(4^\ell, t)$ 个节点，因此内部节点重算总数满足开题报告式(3)：
$$q \le \sum_{\ell=0}^{d-1} \min(4^\ell, t) = O\!\left(t \left[1 + \log_4\!\left(\frac{n}{t}\right)\right]\right)$$

表 2 对比了本文四叉树稳定授权根与“纯格基向量/聚合承诺 + 证据链”路线 [23–25] 及一维线性分块路线 [15, 16] 的渐近时空复杂度与机制差异：

| 对比维度 | 格基向量/聚合承诺 + 证据链 [23–25] | 一维线性分块授权 [15, 16] | **PQ-VEIL 四叉树双根（本文）** |
| :--- | :--- | :--- | :--- |
| **公共参数 / CRS 空间** | $O(n \cdot \text{poly}(\lambda))$（大，常需可信设置） | $O(1)$（仅签名与 LCH 公钥） | **$O(1)$（透明无 CRS）** |
| **结构级不可变区保护** | 不支持（所有位置等价） | 支持（仅一维块级） | **支持（二维完整子树 + 像素级掩码）** |
| **局部更新 $t$ 块的维护代价** | 需同步更新其余位置开口提示 | $O(n)$ 重算整表或逐块验签 | **$O(t[1+\log_4(n/t)])$ 轻量哈希 + $O(t)$ LCH 适配，未改块零更新** |
| **$k$ 次连续编辑后的来源核验** | $O(k)$（必须回溯全链） | 稳定但无分层子树压缩 | **仅验 $R_{\text{auth}}$ 恒定 $O(1)$；全链审计 $O(k)$** |
| **后续 ZKP 电路友好度** | 格基聚合开口入电路约束极重 | 无法利用二维空间局部性 | **双根解耦，$R_{\text{content}}$ 轻量哈希天然适配子树复用与折叠** |

---

## 6. 原型实现与实验评估

### 6.1 实验环境与控制变量设置

- **硬件与软件**：Apple M2 (ARM64), 16 GB 统一内存，macOS (Darwin 27.2.0)，`rustc 1.100.1 --release`；核心库 `pq-veil-core`、Web 平台 `pq-veil-server` 与基准测试 `pq-veil-bench` 均已开源归档。
- **统计口径**：区分冷启动（Cold）与预热稳态（Warm），重复测量取**中位数（Median）与四分位区间（IQR）**；所有通信/存储开销统一采用**紧凑二进制编码字节数**。
- **严格控制变量**：全套定量性能实验（Exp 3、Exp 4、Exp 5）统一采用正式 ≥ 128-bit 模块格后量子参数 `Module-SIS PQ-128`（$N=256, d=2 \Rightarrow n_{\text{eff}}=512, q=2^{22}, \text{pk}=69.0\text{ KB}$）。Exp 5 中，B2（经典 P-256 EC-CH）运行在与 PQ-VEIL **完全相同的四叉树双根与全套 ML-DSA 验签壳子**下；B3（一维线性分块）使用与 PQ-VEIL **完全相同的 `Module-SIS PQ-128` 原语与 ML-DSA-65**，所有指标完整实测、零占位符。

### 6.2 实验 1：安全性与功能正确性检测矩阵

在 `PQ-128` 参数下对 2 组正向场景与 10 类攻击反例进行自动化测试（详见 `exp1_security_matrix.csv`），结果如表 3 所示：**合法用例 100% 通过，10 类攻击反例 100% 拒绝**。

| 编号 | 类别 | 测试场景 | 预期 | 实测 | 触发错误码 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| V1 | 正向 | 原始未修改图像验证 | Accept | Accept | `VerifiedOriginal` |
| V2 | 正向 | 多编辑者连续 2 次合规编辑（无原签名者参与） | Accept | Accept | `VerifiedEdited (edit_count=2)` |
| A1 | 反例 | 篡改不可编辑叶块 1-bit 像素 | Reject | Reject | `AuthRootMismatch` |
| A2 | 反例 | 边界叶块内只读像素越界写入 | Reject | Reject | `UnauthorizedLeafEdit` / `UnauthorizedPixelWrite` |
| A3 | 反例 | 跨位置互换两个可编辑叶块的 LCH 随机量 | Reject | Reject | `AuthRootMismatch` |
| A4 | 反例 | 跨请求拼接（Request 1 + Receipt 2） | Reject | Reject | `BindingMismatch` |
| A5 | 反例 | 跳过中间编辑步骤（断链） | Reject | Reject | `BindingMismatch` |
| A6 | 反例 | 编辑后丢弃编辑链冒充原图 | Reject | Reject | `IncompleteMaterial` |
| A7 | 反例 | 操作参数超限（`BoxBlur radius=5 > max_radius=2`） | Reject | Reject | `PolicyViolation` |
| A8 | 反例 | 跨编辑者越权修改他人授权区域 | Reject | Reject | `PolicyViolation` |
| A9 | 反例 | 链内重复 `req_id` 重放 | Reject | Reject | `BindingMismatch` |
| A10 | 反例 | 空编辑区域刷链请求 | Reject | Reject | `PolicyViolation` |

### 6.3 实验 2：编辑面积比例、空间形状与邻域复杂度分析

在 `512×512` 图像（`b=16`, $n=1024, d=5$）上扫描 1%–100% 编辑面积比例，对比集中连续矩形区域与分散多块区域的内部节点重算数 $q$ 及 `BoxBlur (r=2)` 只读邻域叶块数 $b$，结果如图 1 所示。

![图 1：实验 2 — 编辑面积比例与空间形状对四叉树内部节点数与邻域叶块的影响](../bench/results/figures/fig1_exp2_shape_complexity.svg)

实验结果表明：
1. 所有配置的实测内部节点数 $q$ 均严格受限于式(3)理论上界；
2. 在同等 **25% 编辑面积**（$k=256$）下，**连续矩形区域**仅需重算 `89` 个内部节点（相对独立路径 `1280` 节省 **93.05%**），比**分散多块区域**（`341` 个节点）少重算 **73.9%**；
3. 对于跨界读取的 `BoxBlur (r=2)` 操作，连续区域的只读邻域叶块仅 `68` 块，而分散区域暴增至 `768` 块（多出 **11.3 倍**），量化印证了连续局部区域对降低后续零知识证明邻域认证开销的决定性作用。

### 6.4 实验 3：图像分辨率与四叉树叶块尺寸权衡

在统一 **Module-SIS PQ-128** 参数（$N=256, d=2 \Rightarrow n_{\text{eff}}=512, q=2^{22}, \text{pk}=69.0\text{ KB}$）与 10% 连续编辑区域下，测试 `256² / 512² / 1024²` 三种分辨率与 `16×16 / 32×32 / 64×64` 三种叶块尺寸的时间与存储权衡，结果见表 4 与图 2。

| 分辨率 | 叶块尺寸 | 总叶块 $n$ | 可编辑叶块 | `SignAuth` (ms) | `SanitizeEdit` (ms) | `VerifyAuth` (ms) | 随机量紧凑体积 (KB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 256×256 | 16×16 | 256 | 36 | 166.2 | 415.0 | 65.2 | 828.0 |
| 256×256 | **32×32** | 64 | 16 | **74.8** | **185.2** | **30.0** | **368.0** |
| 256×256 | 64×64 | 16 | 4 | 20.2 | 49.0 | 9.2 | 92.0 |
| 512×512 | 16×16 | 1024 | 144 | 660.0 | 1651.0 | 257.7 | 3312.0 |
| 512×512 | **32×32** | 256 | 36 | **169.1** | **419.4** | **68.7** | **828.0** |
| 512×512 | **64×64** | 64 | 16 | **78.7** | **191.2** | **33.5** | **368.0** |
| 1024×1024 | 16×16 | 4096 | 484 | 2231.3 | 5551.7 | 869.0 | 11132.0 |
| 1024×1024 | **32×32** | 1024 | 144 | **677.6** | **1673.2** | **271.9** | **3312.0** |
| 1024×1024 | **64×64** | 256 | 36 | **184.3** | **441.9** | **83.0** | **828.0** |

![图 2：实验 3 — 图像分辨率与四叉树叶块尺寸的时间/存储权衡 (统一 Module-SIS PQ-128)](../bench/results/figures/fig2_exp3_blocksize_tradeoff.svg)

**分析**：依托像素级 `BoundaryMask` 保持边界精度，将 `512×512` 图像的叶块选为 `32×32`（或 `1024×1024` 选为 `64×64`），可使 `VerifyAuth` 稳定在 **`68.7–83.0 ms`**、`SanitizeEdit` 稳定在 **`~0.42–0.44 s`**、随机量总体积控制在 **`828 KB`**，在精度、时间与存储间取得最优平衡。

### 6.5 实验 4：50 次连续编辑稳定性与稳定授权根 $O(1)$ vs 证据链 $O(k)$ 对比

在 `256×256`（`b=32`, 4 个可编辑叶块，统一 **Module-SIS PQ-128**）图像上连续执行 **50 次** 合规编辑（原始授权者全程不参与），测量结果见表 5 与图 3。

| 编辑次数 $k$ | $R_{\text{auth}}$ 保持 | 单块随机量 (B) | $\|\mathbf{r}'\|_2$ ($\beta=5604.09$) | 单次净化 (ms) | **仅验 $R_{\text{auth}}$ (ms)** | 验完整证据链 (ms) | **仅验 $R_{\text{auth}}$ 材料 (KB)** | 完整证据链材料 (KB) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `true` | 23,552 | 2764.5 | 46.6 | **8.04** | 9.09 | **100.51** | 206.34 |
| 5 | `true` | 23,552 | 2764.2 | 46.8 | **8.00** | 10.72 | **100.51** | 629.66 |
| 10 | `true` | 23,552 | 2746.2 | 46.6 | **7.89** | 12.86 | **100.51** | 1158.81 |
| 20 | `true` | 23,552 | 2944.3 | 46.7 | **8.12** | 17.40 | **100.51** | 2217.11 |
| 30 | `true` | 23,552 | 2878.1 | 46.6 | **7.56** | 21.77 | **100.51** | 3275.41 |
| 50 | `true` | 23,552 | 2754.5 | 47.0 | **7.86** | 30.69 | **100.51** | 5392.01 |

![图 3：实验 4 — 50 次连续编辑稳定性与稳定授权根 O(1) vs 完整证据链 O(k) 对比](../bench/results/figures/fig3_exp4_consecutive_edits.svg)

**分析**：
1. 经过 50 次连续适配，$R_{\text{auth}}$ **100% 保持不变**，单块随机量字节数严格恒定为 `23,552 B`，欧氏范数稳定在 `2746–2944`（约为允许上界 $\beta$ 的一半），单次 4 块净化耗时恒定在 **`~46.6 ms`**，验证了 MP12 原像重采样的**零膨胀稳定性**。
2. 相比必须沿历史链回溯的 $O(k)$ 方案，稳定授权根 $R_{\text{auth}}$ 使轻量化来源与不可变区核验严格保持 **$O(1)$ 常数复杂度**：在 $k=50$ 时验证提速 **3.9 倍**（`7.86 ms` vs `30.69 ms`）、传输材料减少 **98.1%**（`100.51 KB` vs `5392.01 KB`）。

### 6.6 实验 5：严格 128-bit 同安全强度控制变量基线对照

在统一 `512×512` 图像、`b=32`（`256` 叶块）、10% 连续编辑区域（`36` 个可编辑叶块）与严格 ≥ 128-bit 安全口径下，对比 4 种方案的端到端性能与紧凑二进制体积，结果见表 6 与图 4。

| 方案 | 安全强度口径 | 抗量子 | 免原签名者编辑 | `KeyGen` (ms) | `SignAuth` (ms) | `Sanitize/Resign` (ms) | `Verify` (ms) | CH 公钥 (KB) | 单块随机量 (B) | 回执体积 (KB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| B1: 纯 ML-DSA-65 整图重签 | NIST-L3-PQ | ✓ | ✗ | 0.21 | 2.6 | 2.7 (需原签名者) | 2.3 | 1.91 | 0 | 3.23 |
| B2: 经典 P-256 四叉树双根 | 128-bit Classic | ✗ | ✓ | 0.13 | 13.8 | 17.7 | 14.2 | 0.03 | 32 | 9.68 |
| B3: 一维线性分块 (`Module-SIS`) | **≥128-bit PQ** | **✓** | **✓** | **1.1** | 167.5 | 365.8 | 66.0 | **69.0** | 23,552 | 844.56 |
| **PQ-VEIL 四叉树双根 (`Module-SIS`)** | **≥128-bit PQ** | **✓** | **✓** | **1.1** | **170.0** | **435.6** | **68.7** | **69.0** | **23,552** | **836.56** |

![图 4：实验 5 — 严格 128-bit 统一 Module-SIS 控制变量基线对照](../bench/results/figures/fig4_exp5_baseline_comparison.svg)

**分析**：
1. **严格控制变量下的四叉树双根边际开销极低（`PQ-VEIL` vs `B3`）**：当 B3 与 PQ-VEIL 采用**完全相同的 Module-SIS PQ-128 原语**（公钥均仅 `69.0 KB`、`KeyGen` 仅 `1.1 ms`）时，PQ-VEIL 仅比一维线性基线多出 **`2.5 ms` 签发（+1.5%）** 与 **`2.7 ms` 验证（+4.1%）**，回执体积反而更小（`836.6 KB` vs `844.6 KB`），却完整获得了二维像素级掩码、版本防替图、**93.05% 路径共享**以及对研究内容二子树复用 ZKP 的原生支持。
2. **抗量子安全代价的客观量化（`PQ-VEIL` vs `B2`）**：在严格对等的 ≥ 128-bit 安全口径下，从不抗量子的经典 P-256 升级至全套模块格后量子方案（ML-DSA-65 + Module-SIS MP12-LCH），单次完整验证仅 **`68.7 ms`**（0.07 秒级），平台净化仅 **`0.44 s`**，公钥仅 **`69.0 KB`**，在保证抗量子安全的同时完全具备工程实用性。

---

## 7. 总结、局限性与下一阶段展望

本文完成了面向图像局部编辑的后量子区域授权方法 **PQ-VEIL（阶段一）** 的协议设计、理论分析、核心引擎、Web 原型及严格 128-bit 定量实验评估，验证了“四叉树 + 像素级边界掩码 + 双根协同 + MP12 标签格变色龙哈希 + ML-DSA-65”路线在安全性、连续编辑稳定性与工程实用性上的有效性。

当前阶段一的客观局限与后续演进方向如下：
1. **多项式乘法 NTT 加速与随机量压缩**：当前 Module-SIS 原型采用 $q=2^{22}$ 下的直接负循环卷积与紧凑 2 字节随机量编码；后续可结合 NTT 友好的素数模数或进一步位打包编码进一步压缩单块随机量与加速多核并行净化。
2. **原图像素隐私保护（研究内容二）**：当前阶段一净化服务通过参考执行器核对明文编辑结果；下一阶段将基于本文预留的 `ProofPayload::Phase2ZkProof` 接口，实现**基于子树复用与深度优先块级折叠的零知识编辑证明**，在不公开原始敏感像素的条件下完成区域内操作正确性与跨界只读邻域真实性的隐私验证。

---

## 参考文献

- [2] NAVEH A, TROMER E. PhotoProof: Cryptographic image authentication for any set of permissible transformations. *IEEE S&P*, 2016: 255-271.
- [3] CHEN H, HUANG X, NING J, et al. VILS: A verifiable image licensing system. *IEEE TIFS*, 2022, 17: 1420-1434.
- [4] XU J, CHEN H, YANG X, et al. Verifiable image revision from chameleon hashes. *Cybersecurity*, 2021, 4(1): 34.
- [5] 陈海霞, 黄欣沂, 张福泰, 等. 基于双线性映射的图像编辑授权与举证. *计算机学报*, 2022, 45(11): 2348-2362.
- [14] DERLER D, KRENN S, SAMELIN K, et al. Fully collision-resistant chameleon-hashes from simpler and post-quantum assumptions. *SCN*, 2020: 427-447.
- [15] LI Y, LIU S. Tagged chameleon hash from lattices and application to redactable blockchain. *PKC*, 2024: 288-320.
- [16] CLERMONT S, DÜZLÜ S, JANSON C, et al. Lattice-based sanitizable signature schemes: Chameleon hash functions and more. *PQCrypto*, 2025: 278-311.
- [17] 赵勇, 杨少军, 张福泰, 等. 基于格的可截取签名方案. *密码学报*, 2022, 9(4): 767-778.
- [20] NIST. Module-lattice-based digital signature standard: FIPS 204. 2024.
- [23] PEIKERT C, PEPIN Z, SHARP C. Vector and functional commitments from lattices. *TCC*, 2021: 480-511.
- [24] WEE H, WU D J. Succinct vector, polynomial, and functional commitments from lattices. *EUROCRYPT*, 2023: 385-416.
- [25] WANG W, ULICHNEY A, PAPAMANTHOU C. BalanceProofs: Maintainable vector commitments with fast aggregation. *USENIX Security*, 2023: 4409-4426.
- [MP12] MICCIANCIO D, PEIKERT C. Trapdoors for lattices: Simpler, tighter, faster, smaller. *EUROCRYPT*, 2012: 700-718.
