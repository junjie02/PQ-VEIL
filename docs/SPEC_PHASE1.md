# PQ-VEIL 阶段一协议与数据结构规范 (v0.1)

> 对应开题报告：**研究内容一 — 基于格基变色龙哈希与四叉树的图像区域授权方法**  
> 本规范用于对齐核心引擎（`core/`）、离线编辑工具（`cli/`）、Web 平台（`web/`）以及论文第三章的形式化定义。

---

## 1. 参与者与职责分离

系统包含四类角色（对应 Web 平台模块与离线客户端）：

| 角色 | 标识 | 运行位置 | 核心职责与持有密钥 |
| :--- | :--- | :--- | :--- |
| **原始授权者 (Issuer)** | `issuer_id` | Web 平台工作台 | 拥有原图、ML-DSA 签名私钥 `sk_issuer`；划分四叉树与授权区域、定义编辑策略、生成双根并签发**来源授权凭证 (`AuthCert`)**。 |
| **编辑者 (Editor)** | `editor_id` | **离线客户端 (`cli/`)** | 持有 ML-DSA 私钥 `sk_editor`；离线持有待编辑图像及授权区域，执行确定性整数编辑，签名生成**编辑申请 (`EditRequest`)**，打包为**提交材料包 (`EditBundle`)**上传至平台。 |
| **编辑服务/净化者 (Sanitizer)** | `sanitizer_id` | Web 平台后端 | 持有格基变色龙哈希陷门私钥 `sk_ch`（或按策略分配的适配陷门）与 ML-DSA 回执签名私钥 `sk_san`；核验编辑申请与（阶段二的）编辑合法性证明，对授权叶块执行格基适配以维持 $R_{\text{auth}}$ 不变，计算新内容根 $R_{\text{new}}$ 并签发**净化回执 (`EditReceipt`)**。 |
| **验证者 (Verifier)** | `verifier` | Web 平台 / 本地工具 | 仅需公开公钥与公开材料；核验 `AuthCert`、`EditRequest`、`EditReceipt` 及当前图像的双根一致性，输出三类确定性判定。 |

---

## 2. 图像规范化与固定四叉树布局 (`ImageLayout`)

1. **图像规范化**：
   - 输入图像统一转换为无损确定性像素矩阵（例如 8-bit RGB，尺寸 $W \times H$），必要时按固定规则补齐（Padding）至 $2^d \times b$（或正方形 $N \times N$，其中 $N = b \cdot 2^d$，$b$ 为叶块边长，如 $b \in \{8, 16, 32, 64\}$）。
   - 记录原始有效尺寸 $(W, H)$ 与补齐后尺寸，确保无压缩歧义。
2. **等深四叉树结构**：
   - 根节点在第 $0$ 层，叶块在第 $d$ 层，叶块总数 $n = 4^d$。
   - 每个节点拥有固定路径编码 $\tau \in \{0,1,2,3\}^*$（孩子次序固定：`0=左上, 1=右上, 2=左下, 3=右下`）。
3. **块级与像素级权限表达**：
   - **块级授权状态**：每个叶块 $i$ 标记为 `Immutable`（不可修改）或 `Editable`（允许适配）。
   - **像素级边界掩码 (`BoundaryMask`)**：对于跨越授权区域边界的 `Editable` 叶块，附带 $b \times b$ 的位图掩码（`1` 表示允许修改像素，`0` 表示只读保护像素）。完全在授权区域内的完整子树可简记为 `FullEditable`，压缩策略体积。

---

## 3. 双类认证根（Dual Roots）与哈希域分离

在同一四叉树拓扑上维护两棵认证树，所有哈希均采用显式**域分离前缀（Domain Separation）**防止跨层/跨类型碰撞：

### 3.1 具体内容根 $R_{\text{content}}$（绑定具体图像版本）
- **叶节点**（所有叶块均采用普通抗碰撞哈希 $H$，如 SHA-256 / BLAKE3，后续预留 ZK 友好哈希接口）：
  $$h_{\text{content}}(\tau_i) = H(\text{"PQVEIL:leaf\_content"} \parallel \text{img\_id} \parallel \tau_i \parallel B_i)$$
- **内部节点**（对应开题报告式(2)）：
  $$h_v(Z) = H(\text{"PQVEIL:node\_content"} \parallel \tau_v \parallel h_{v_0} \parallel h_{v_1} \parallel h_{v_2} \parallel h_{v_3})$$
- 根节点记为 $R_{\text{content}}$。原始图像记为 $R_{\text{orig}}$，一次编辑前后分别记为 $R_{\text{old}}, R_{\text{new}}$。

### 3.2 稳定授权根 $R_{\text{auth}}$（维持来源与空间授权）
- **不可编辑叶块**（`Immutable`）：
  $$h_{\text{auth}}(\tau_i) = H(\text{"PQVEIL:leaf\_auth\_fixed"} \parallel \text{ctx}_i \parallel H(B_i))$$
- **可编辑叶块**（`Editable`）：
  先计算带上下文的格基变色龙哈希：
  $$c_i = \text{CH}(\text{pk}_{\text{ch}}, \text{tag}_i, H(B_i); r_i)$$
  再经固定外层绑定进入四叉树：
  $$h_{\text{auth}}(\tau_i) = H(\text{"PQVEIL:leaf\_auth\_ch"} \parallel \text{ctx}_i \parallel c_i)$$
  其中上下文 $\text{ctx}_i = \text{img\_id} \parallel \text{policy\_id} \parallel \tau_i \parallel \text{mask\_hash}_i$，标签 $\text{tag}_i = H(\text{ctx}_i)$。
- **内部节点**：
  $$h^{\text{auth}}_v = H(\text{"PQVEIL:node\_auth"} \parallel \tau_v \parallel h^{\text{auth}}_{v_0} \parallel h^{\text{auth}}_{v_1} \parallel h^{\text{auth}}_{v_2} \parallel h^{\text{auth}}_{v_3})$$
- **稳定根不变性**：当且仅当修改发生在已授权叶块且净化者合法适配出新随机量 $r'_i$ 使得 $c_i$ 保持不变时，$R_{\text{auth}}$ 严格保持不变。

---

## 4. 四个固定事务绑定字段与核心数据结构

所有协议凭证均强制携带并核对以下 **4 个公共绑定字段**：
1. `img_id`：图像唯一标识（例如 $H(\text{"PQVEIL:img\_id"} \parallel \text{pk}_{\text{issuer}} \parallel \text{nonce} \parallel R_{\text{orig}})$）
2. `layout_hash`：`ImageLayout` 的规范哈希
3. `policy_id`：区域与操作策略 `RegionPolicy` 的规范哈希
4. `content_root`：对应的具体内容根（初始为 $R_{\text{orig}}$，编辑事务中成对绑定 $R_{\text{old}}, R_{\text{new}}$）

### 核心对象定义
- **`IdentityRecord`（平台身份分发）**：`{ user_id, role, ml_dsa_pk, issued_at, platform_sig }`
- **`RegionPolicy`**：`{ policy_id, img_id, layout_hash, rules: [ { editor_id, allowed_subtrees, boundary_masks, allowed_ops_with_params } ], ch_pk }`
- **`AuthCert`（来源授权凭证）**：`{ img_id, layout, policy, R_auth, R_orig, issuer_id, sig_issuer }`
- **`EditRequest`（离线编辑申请）**：`{ req_id, img_id, layout_hash, policy_id, editor_id, target_region_subset, op_spec, R_old, R_new, sig_editor }`
- **`EditBundle`（离线提交材料包）**：`{ request: EditRequest, edited_blocks_or_image, proof_payload (阶段一占位/明文校验，阶段二替换为ZK证明) }`
- **`EditReceipt`（平台净化回执）**：`{ receipt_id, req_id, img_id, layout_hash, policy_id, R_auth, R_old, R_new, adapted_randomness_map, sanitizer_id, sig_sanitizer }`

---

## 5. 验证判定规则（三类输出）

`VerifyAuth(AuthCert, current_image, optional_chain_of_[EditRequest, EditReceipt], current_ch_randomness)`：

1. **`VerifiedOriginal`（内容一致）**：`AuthCert` 签名有效，且由当前图像重建的 $R_{\text{content}} == R_{\text{orig}}$，且 $R_{\text{auth}}$ 匹配。
2. **`VerifiedEdited`（已认证编辑）**：`AuthCert` 有效；$R_{\text{content}} \neq R_{\text{orig}}$；编辑链上每一步的 `EditRequest` 与 `EditReceipt` 签名均有效；四个公共绑定字段首尾一致且版本链连续（$R_{\text{orig}} \to R_1 \to \dots \to R_{\text{curr}}$）；所有请求区域与操作均在 `RegionPolicy` 允许范围内；当前图像与适配随机量重建的 $R_{\text{auth}}$ 严格等于 `AuthCert.R_auth` 且 $R_{\text{content}} == R_{\text{curr}}$。
3. **`IncompleteOrInvalid`（认证不完整/失败）**：上述任一检查失败或材料缺失，返回具体错误码（便于安全反例测试断言）。

---

## 6. 阶段一必须覆盖的安全反例清单

以下反例均需编写自动化测试用例，要求 `VerifyAuth` / `SanitizeEdit` **100% 拒绝**：
1. **未授权块修改**：修改 `Immutable` 叶块像素。
2. **块内越界写入**：修改 `Editable` 叶块中边界掩码为 `0` 的只读像素。
3. **跨图像复用**：将图像 A 的 `EditReceipt` 或随机量 $r_i$ 替换到图像 B。
4. **跨位置复用**：将同一图像中路径 $\tau_i$ 的叶块/随机量替换到路径 $\tau_j$（或交换兄弟节点次序）。
5. **跨请求拼接**：将请求 1 的 `EditRequest` 与请求 2 的 `EditReceipt` 混用，或篡改版本号跳过中间状态。
6. **越权操作/参数超限**：编辑者申请策略未允许的操作或超出参数上限（如模糊半径超标）。
7. **伪造内容根**：提交与实际图像像素不匹配的 $R_{\text{old}}$ 或 $R_{\text{new}}$。
8. **连续多次适配稳定性测试（正向压力检查）**：对同一叶块连续执行 20 次合规适配，断言 $R_{\text{auth}}$ 始终不变、且每次生成的 $r'_i$ 长度与范数维持在同一上界内不发散。
