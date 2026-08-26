# CipherSparse - 稀疏矩阵链乘法同态加密系统 / Sparse Matrix Chain Multiplication FHE System

基于 Lattigo v6 的稀疏矩阵链乘法全同态加密（FHE）系统。支持 **CKKS**（浮点数近似）和 **BFV**（整数精确）两种加密方案，采用分批（chunk-based）加密策略实现大规模矩阵的内存受限计算。

A Fully Homomorphic Encryption (FHE) system for sparse matrix chain multiplication based on Lattigo v6. Supports both **CKKS** (floating-point approximation) and **BFV** (integer exact) encryption schemes, using a chunk-based encryption strategy for memory-constrained large-scale computation.

---

## 特性 / Features

- **双方案支持 / Dual Scheme**: Threshold CKKS（浮点数/floating-point）和 Threshold BFV（整数/integer）
- **分批加密 / Chunk-based**: 按可用内存动态分块，避免 OOM
- **流式解密 / Streaming Decrypt**: 每解密一个密文立即写盘，峰值内存 O(1)
- **稀疏优化 / Sparse Optimization**: 仅对非零路径做哈希匹配和加密
- **COO 存储 / COO Storage**: 稀疏矩阵以坐标格式存储，节省内存
- **去重哈希 / Deduplicated Hashing**: 行/列索引去重后仅计算一次 HMAC-SHA256
- **密文归档 / Ciphertext Archive**: 多个密文打包为单个归档文件，减少文件数

## 环境要求 / Requirements

| 项目 / Item | 要求 / Requirement |
|-------------|---------------------|
| Go | >= 1.24.0 |
| 依赖 / Dependency | github.com/tuneinsight/lattigo/v6 v6.2.0 |
| 系统内存 / System Memory | >= 8GB |

## 安装 / Installation

```bash
# 1. 安装 Go 1.24.0 (Ubuntu/Debian)
# Install Go 1.24.0
wget https://go.dev/dl/go1.24.0.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.24.0.linux-amd64.tar.gz
export PATH=$PATH:/usr/local/go/bin

# 验证 Go 版本 / Verify Go version
go version

# 2. 克隆项目 / Clone project
cd CipherSparse

# 3. 下载依赖（包括 Lattigo v6）/ Download dependencies
go mod download

# 4. 验证构建 / Verify build
go build .
go vet ./...
```

## 使用方法 / Usage

### 运行 / Run

修改 `main.go` 中的参数后直接运行：

Modify parameters in `main.go` and run:

```bash
go run main.go
```

### 入口函数 / Entry Point

所有计算通过 `MatrixChainMult` 函数调用：

All computations are invoked through `MatrixChainMult`:

```go
func MatrixChainMult(dims [][2]int, flags []int, nnzRatio float64, scheme SchemeType)
```

### 参数说明 / Parameters

| 参数 / Param | 类型 / Type | 说明 / Description |
|-------------|------------|-------------------|
| `dims` | `[][2]int` | 矩阵维度列表，每个元素 `[rows, cols]` / Matrix dimension list, each `[rows, cols]` |
| `flags` | `[]int` | 稠密标志，`0`=稀疏, `1`=稠密 / Density flag, `0`=sparse, `1`=dense |
| `nnzRatio` | `float64` | 稀疏度系数，非零值数 = `nnzRatio × max(rows, cols)` / Sparsity factor, nnz = `nnzRatio × max(rows, cols)` |
| `scheme` | `SchemeType` | FHE 方案：`SchemeCKKS` 或 `SchemeBFV` / FHE scheme: `SchemeCKKS` or `SchemeBFV` |

### 示例 / Examples

#### 示例 1：小规模快速验证 / Small-scale Quick Test

```go
scheme := SchemeCKKS
dims := [][2]int{{10, 10}, {10, 5}}
flags := []int{0, 1}     // 稀疏 × 稠密 / sparse × dense
nnzRatio := 2.0          // 非零值 = 2 × max(10,10) = 20
MatrixChainMult(dims, flags, nnzRatio, scheme)
```

#### 示例 2：大规模稀疏矩阵链乘 / Large-scale Sparse Chain

```go
scheme := SchemeBFV
d := 1 << 10             // d = 1024
dims := [][2]int{{d, d}, {d, d}, {d, d}}
flags := []int{0, 0, 0}  // 全稀疏 / all sparse
nnzRatio := 10.0          // 非零值 = 10 × 1024 = 10240
MatrixChainMult(dims, flags, nnzRatio, scheme)
```

#### 示例 3：稀疏矩阵乘稠密向量 / Sparse × Dense Vector

```go
d := 1 << 17             // d = 131072
dims := [][2]int{{d, d}, {d, 1}}
flags := []int{0, 1}     // 稀疏矩阵 × 稠密向量 / sparse × dense vector
nnzRatio := 10.0
MatrixChainMult(dims, flags, nnzRatio, scheme)
```

## 架构 / Architecture

### 处理流程 / Pipeline

```
Step 1:   生成稀疏/稠密矩阵 → 明文链乘（COO 格式哈希聚合）
          Generate sparse/dense matrices → plaintext chain mult (COO hash aggregation)
Step 2:   初始化 FHE 加密环境（CKKS 或 BFV）
          Initialize FHE environment (CKKS or BFV)
Step 3:   索引哈希映射（HMAC-SHA256）
          Index hash mapping (HMAC-SHA256)
Step 4:   哈希路径匹配（寻找非零值乘法路径）
          Hash path matching (find non-zero multiplication paths)
Step 5:   扩展匹配（补齐稠密矩阵的 dummy 条目）
          Expand matches (pad dummy entries for dense matrices)
Step 6:   重排序（按展开顺序排列非零值）
          Reorder (arrange non-zero values by expanded order)
Step 7:   构建哈希映射（去重优化：唯一值仅哈希一次）
          Build hash mapping (deduplication: hash unique values only)
Step 8:   分批加密 + 密文链乘（按 chunkBlocks 分批）
          Chunk-based encryption + ciphertext chain mult (batch by chunkBlocks)
Step 9:   流式解密（每个密文解密后立即写盘）
          Streaming decryption (write each decrypted CT to disk immediately)
Step 10:  哈希匹配对比（解密结果 vs 明文结果）
          Hash match comparison (decrypted vs plaintext results)
```

### 分批加密策略 / Chunk-based Encryption

系统根据当前可用内存动态计算 `chunkBlocks`，每个 chunk 独立处理：

The system dynamically calculates `chunkBlocks` based on available memory:

```
Memory planning:
  per-CT size ≈ (degree+1) × N × L × 8 × 1.2
  per-chunk memory = per-CT × (1 + safetyFactor) × numMatrices
  chunkBlocks = (MemAvailable - Reserved) / per-chunk memory

Processing:
  for each chunk:
    encrypt[chunkBlocks × numMatrices] ciphertexts
    chain multiply (MulRelinNew)
    save archive to disk
```

### 流式 I/O / Streaming I/O

| 操作 / Operation | 方式 / Method | 内存占用 / Memory |
|-----------------|---------------|-------------------|
| 密文存储 / CT Storage | 长度前缀二进制帧，归档打包 / Length-prefixed binary frames | O(单个密文 / single CT) |
| 解密写盘 / Decrypt Write | 每密文解密后立即 `AppendFloat64SliceBinary` | O(单个密文 / single CT) |
| 结果加载 / Result Load | `LoadFloat64SliceBinary` 一次性读取 / One-time read | O(总量 / total) |

### 输出文件结构 / Output Structure

```
mcmat_output/
├── plaintext_result.gob      # 明文乘法结果（GOB 编码）/ Plaintext result (GOB)
├── decrypted_values.bin      # 解密后的明文值（原始二进制）/ Decrypted values (raw binary)
└── ciphertexts/              # 密文归档目录 / Ciphertext archives
    ├── chunk_0000.bin        # 每 chunk 一个归档 / One archive per chunk
    ├── chunk_0039.bin        # 格式: [uint32 count][uint32 len][data]...
    └── ...
```

## 项目结构 / Project Structure

```
CipherSparse/
├── main.go                        # 入口函数 / Entry point
├── CipherSparse.go                # 主调度逻辑 / Main orchestration (MatrixChainMult)
├── plaintext_sparse_mult.go       # 稀疏矩阵明文乘法 / Sparse plaintext multiplication
├── matrix_gen.go                  # 稀疏/稠密矩阵生成 / Matrix generation
├── ckks.go                        # CKKS 加密/解密/乘法 / CKKS encrypt/decrypt/mult
├── bgv.go                         # BFV 加密/解密/乘法 / BFV encrypt/decrypt/mult
├── types.go                       # 数据结构定义 / Data structures
├── expandpairs.go                 # 匹配扩展（dummy 补齐）/ Match expansion
├── pairsoper.go                   # 哈希路径匹配 / Hash path matching
├── segTree.go                     # 最小频率线段树 / Min-frequency segment tree
├── keyedhash.go                   # HMAC-SHA256 索引哈希 / HMAC-SHA256 hashing
└── diskio.go                      # 磁盘 I/O 工具 / Disk I/O utilities
```

## 注意事项 / Notes

1. **运行环境 / Runtime**: 大规模稀疏矩阵乘法（d ≥ 2¹⁰）建议使用 16GB+ 内存的服务器环境，以确保加密和解密过程的稳定性。For large-scale sparse matrix multiplication (d ≥ 2¹⁰), a server with 16GB+ RAM is recommended for stability.

## License

...
