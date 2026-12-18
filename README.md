# CipherSparse — 稀疏矩阵链乘法全同态加密系统

基于 [Lattigo v6](https://github.com/tuneinsight/lattigo) 的稀疏矩阵链乘法全同态加密（FHE）系统。支持 **Threshold CKKS**（浮点数近似）和 **Threshold BFV**（整数精确）两种加密方案。

核心思想：将稀疏矩阵乘法的"多条链乘路径贡献同一目标 pair"这一特性转化为**按 pair 哈希分层**，使同一 pair 的不同路径在各层占据相同的 slot 位置，加密后跨层同态加一次性完成聚合，最终只需解密 Layer 1 大小的密文。

## 核心方案

### 多密钥哈希

为 n 个矩阵生成 **n+1 个 HMAC-SHA256 密钥**，相邻矩阵的列/行索引共用同一份密钥：

```
hks[0]  → 矩阵 M1 的行索引
hks[1]  → 矩阵 M1 的列索引  =  M2 的行索引    ← 共用密钥
hks[2]  → 矩阵 M2 的列索引  =  M3 的行索引    ← 共用密钥
...
hks[n]  → 矩阵 Mn 的列索引
```

### 按 PairHash 排序分层

对 FindAllChains 找到的所有链乘路径（real entries），按 pair 哈希索引分组：

```
pairHash = PairHash{
    RH = hks[0].HashIndex(M1.row_idx),   // 首矩阵行哈希
    CH = hks[n].HashIndex(Mn.col_idx),    // 末矩阵列哈希
}
```

**排序规则**（确定性，可复现）：`频率 DESC → RH ASC → CH ASC`。

分层逻辑：pairHash 出现 freq 次 → 分布到 Layer 1 ~ Layer freq，每层取一条路径。各层 entries 自然递减，不额外填 dummy。

### 跨层同 chunk 加密 + 同态加

```
chunkIdx 遍历 Layer 1 的 49 个 chunks:
  ├─ chunk 0:  Layer1 + Layer2 + ... + Layer8 有数据
  │            → 各层 Encrypt + ChainMult → 同态 Add → 1 个聚合密文
  ├─ chunk 1~12: Layer1 + Layer2 + Layer3 有数据
  │            → 各层 Encrypt + ChainMult → 同态 Add → 1 个聚合密文
  └─ chunk 13~48: 只有 Layer1 有数据
               → Layer1 Encrypt + ChainMult → 直接用 → 1 个密文

最终密文数 = Layer 1 blocks（本例 49 blocks），只解密这 49 次
```

数学上：同 chunk 同 slot 位置 = 同一 pairHash → `Enc(Σ Ak×Bk×Ck) = Σ Enc(Ak×Bk×Ck)`，同态加后一次性解密即还原明文 Result。

## 特性

- **多密钥哈希 / Multi-key Hashing**：n+1 份 HMAC-SHA256，相邻矩阵列/行共用密钥，避免明文维度信息泄漏
- **PairHash 分层 / PairHash Layering**：按首末矩阵行列索引的哈希对排序分层，确定性重排序
- **跨层同态加 / Cross-layer Homomorphic Add**：同 chunk 各层密文直接 AddNew，聚合在密文域完成
- **最少解密 / Minimal Decryption**：只解密 Layer 1 大小的聚合密文（本例 49 次），而非各层独立解密
- **双方案支持 / Dual Scheme**：Threshold CKKS（浮点数）和 Threshold BFV（整数）
- **dummy 隔离 / Dummy Isolation**：ExpandMatches 造的 dummy 不进入 expandedPro，不影响密文
- **密文归档 / Ciphertext Archive**：长度前缀二进制帧打包，减少文件数

## 环境要求

| 项目 | 要求 |
|------|------|
| Go | >= 1.24.0 |
| 依赖 | github.com/tuneinsight/lattigo/v6 v6.2.0 |
| 系统内存 | >= 8GB |

## 安装

```bash
# 克隆 + 拉依赖
git clone <this-repo> && cd CipherSparse
go mod download

# 构建验证
go build .
go vet ./...
```

## 使用

修改 `main.go` 参数后运行：

```bash
go run .
```

### 入口函数

```go
func MatrixChainMult(dims [][2]int, flags []int, nnzRatio float64, scheme SchemeType)
```

| 参数 | 类型 | 说明 |
|------|------|------|
| `dims` | `[][2]int` | 矩阵维度列表，每个 `[rows, cols]` |
| `flags` | `[]int` | 稠密标志，`0`=稀疏, `1`=稠密 |
| `nnzRatio` | `float64` | 稀疏度系数：非零值数 = `nnzRatio × max(rows, cols)` |
| `scheme` | `SchemeType` | `SchemeCKKS` 或 `SchemeBFV` |

### 示例

```go
// 3 个 1024×1024 稀疏矩阵链乘
scheme := SchemeCKKS
d := 1 << 10
dims := [][2]int{{d, d}, {d, d}, {d, d}}
flags := []int{0, 0, 0}
nnzRatio := 10.0
MatrixChainMult(dims, flags, nnzRatio, scheme)
```

## 处理流程

```
Step 1:   生成稀疏/稠密矩阵 → 明文链乘（COO 格式哈希聚合，保存 plaintext_result.gob）
Step 2:   初始化 FHE 加密环境（Threshold CKKS 或 Threshold BFV）
Step 3:   生成 n+1 份 HMAC-SHA256 密钥（hks[0..n]），相邻矩阵列/行共用
Step 4:   哈希路径匹配（pairsoper），寻找所有非零值链乘路径
Step 5:   ExpandMatches（补 dummy，使各 slot 频率均衡）
Step 5a:  BuildExpandedPro —— 按 PairHash{RH, CH} 分组+排序+分层
          排序规则: freq DESC → RH ASC → CH ASC
          返回 expandedPro.Layers[0..maxFreq-1] + expandedPro.PairHashKeys[]
Step 6:   分层重排序（layersReordered）—— 从 matrices 查表取各层非零值
Step 7:   PairHash → pos 映射（pairToAggPos）—— 直接用 PairHashKeys 数组下标
Step 8:   跨 chunk 加密 + 链乘 + 同态加 —— 每个 chunkIdx 处有数据的层
          各自 EncryptReorderedChunkCKKS/BGV + MultiplyEncryptedChunkCKKS/BGV
          → AddCiphertextsChunkCKKS/BGV → 存盘 aggregated/chunk_XXXX.bin
Step 9:   解密聚合密文（仅 Layer 1 大小的 blocks 数）→ aggregated[]
Step 10:  PairHash 匹配对比 —— 明文 Result 用 PairHash{RH, CH} 建 map
          聚合结果用 pairToAggPos 建 map → 对比 → 100% 匹配
```

## 项目结构

```
CipherSparse/
├── main.go                        # 入口
├── CipherSparse.go                # 主调度（MatrixChainMult，Step 1-10）
├── types.go                       # PairHash, ExpandedPro, ExpandedProLayer 等
├── keyedhash.go                   # NewKeyedHashes(n+1)，HashIndex → HMAC-SHA256
├── pairsoper.go                   # FindAllChains —— 哈希路径匹配
├── segTree.go                     # 最小频率线段树（dummy 均衡用）
├── expandpairs.go                 # ExpandMatches + BuildExpandedPro（PairHash 排序分层）
├── matrix_gen.go                  # 稀疏/稠密矩阵生成
├── plaintext_sparse_mult.go       # 明文稀疏矩阵链乘（验证用）
├── ckks.go                        # CKKS: EncryptReorderedChunk / MultiplyEncryptedChunk / AddCiphertextsChunk
├── bgv.go                         # BFV: 同上
└── diskio.go                      # 密文存盘/加载（长度前缀二进制帧归档）
```

## 输出

运行后生成于 `mcmat_output/`：

```
mcmat_output/
├── plaintext_result.gob           # 明文乘法结果（GOB 编码，验证用）
├── aggregated_values.bin          # 解密后聚合值（顺序 = PairHashKeys 排序位置）
└── ciphertexts/aggregated/
    └── chunk_0000.bin ~ chunk_XXXX.bin   # 聚合密文（Layer 1 大小的 blocks 数）
```

## 验证结果（3 个 1024×1024 稀疏矩阵，nnzRatio=10）

```
Layer 1 (freq≥1): 394,266 entries → 49 blocks
Layer 2 (freq≥2): 102,365 entries
Layer 3 (freq≥3):  21,638 entries
Layer 4 (freq≥4):   4,047 entries
Layer 5 (freq≥5):     643 entries
Layer 6 (freq≥6):      82 entries
Layer 7 (freq≥7):      10 entries
Layer 8 (freq≥8):       1 entry

最终聚合密文: 49 blocks（仅 Layer 1 大小）
同态加时间:   ~0.006s（远小于加密/链乘）

明文 PairHash:  394,266
聚合 PairHash:  394,266
匹配:          394,266 / 394,266 = 100%
extra pair:    0
最大绝对差:     0.0
```

## License

...
