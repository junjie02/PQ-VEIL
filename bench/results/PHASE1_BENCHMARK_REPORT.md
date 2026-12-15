# PQ-VEIL 阶段一（研究内容一）定量实验数据汇总（封板版 · 统一 Module-SIS PQ-128）

> 所有原始 CSV 数据由 `cargo run --release -p pq-veil-bench` 在 Apple M2 (ARM64, 16 GB, `rustc 1.100.1 --release`) 统一硬件下生成，全部性能实验统一采用正式 **≥ 128-bit 后量子 Module-SIS 参数**（$N=256, d=2 \Rightarrow n_{\text{eff}}=512, q=2^{22}, \delta_0 \approx 1.0028, \text{pk}=69.0\text{ KB}$），详细理论与完整论文式分析见 [docs/PHASE1_TECHNICAL_REPORT.md](../../docs/PHASE1_TECHNICAL_REPORT.md)。

- **Exp 1** (`exp1_security_matrix.csv`)：2 组正向用例 100% 通过，10 类安全攻击反例 100% 拒绝。
- **Exp 2** (`exp2_area_shape_complexity.csv`)：全配置满足式(3)上界；25% 连续区域较独立路径节省 **93.05%** 内部哈希，较分散区域少 **73.9%** 内部节点与 **91.1%** `BoxBlur` 只读邻域。
- **Exp 3** (`exp3_blocksize_resolution_tradeoff.csv`)：`512×512, b=32`（36 块）`SignAuth=169.1 ms`, `Sanitize=419.4 ms`, `Verify=68.7 ms`, `rand=828 KB`；`1024×1024, b=64`（36 块）`SignAuth=184.3 ms`, `Sanitize=441.9 ms`, `Verify=83.0 ms`, `rand=828 KB`。
- **Exp 4** (`exp4_consecutive_edits_stability.csv`)：50 次连续编辑 $R_{\text{auth}}$ 100% 恒定、随机量零膨胀（`23,552 B`, $\|\mathbf{r}'\|_2 \approx 2746\text{--}2944 < \beta=5604.1$）；仅验 $R_{\text{auth}}$ 恒定 **`7.86 ms` / `100.5 KB` ($O(1)$)**，较 50 步完整证据链（`30.69 ms` / `5392.0 KB`）快 **3.9×**、省 **98.1%** 传输材料。
- **Exp 5** (`exp5_baseline_comparison.csv`)：`512×512, b=32`, 10% 编辑（36 块），B3 与 PQ-VEIL 统一采用 `Module-SIS PQ-128`：
  - B1 (纯 ML-DSA-65): `Sign=2.6ms`, `Resign=2.7ms`, `Verify=2.3ms`
  - B2 (经典 P-256 四叉树): `Sign=13.8ms`, `Sanitize=17.7ms`, `Verify=14.2ms`
  - B3 (一维线性 Module-SIS): `KeyGen=1.1ms`, `Sign=167.5ms`, `Sanitize=365.8ms`, `Verify=66.0ms`, `pk=69.0KB`, `Receipt=844.6KB`
  - **PQ-VEIL (四叉树双根 Module-SIS)**: `KeyGen=1.1ms`, `Sign=170.0ms` (+1.5%), `Sanitize=435.6ms`, `Verify=68.7ms` (+4.1%), `pk=69.0KB`, `Receipt=836.6KB`
