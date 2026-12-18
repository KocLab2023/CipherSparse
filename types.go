package main

import (
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

////////////////////////////////////////////////////////////////////////////////
// FHE 方案类型 / FHE Scheme Types
////////////////////////////////////////////////////////////////////////////////

// SchemeType FHE 加密方案选择枚举
// FHE encryption scheme selector enumeration
type SchemeType int

const (
	SchemeCKKS SchemeType = iota // 阈值 CKKS 方案（浮点近似加密，非零值 float64）
	                              // Threshold CKKS (approximate floating-point, values as float64)
	SchemeBFV                    // 阈值 BFV/BGV 方案（整数精确加密，非零值以 int64 加密）
	                              // Threshold BFV/BGV (exact integer encryption, values as int64)
)

// String 返回方案的人类可读名称
// Returns human-readable scheme name
func (s SchemeType) String() string {
	switch s {
	case SchemeCKKS:
		return "Threshold CKKS (float64)"
	case SchemeBFV:
		return "Threshold BFV/BGV (int64)"
	default:
		return "Unknown"
	}
}

////////////////////////////////////////////////////////////////////////////////
// CKKS 加密环境 / CKKS Encryption Environment
////////////////////////////////////////////////////////////////////////////////

// ThresholdCKKS 阈值 CKKS 加密环境（2 方）
// 包含参数、密钥、编码器、加密器、求值器
// Threshold CKKS encryption environment (2-party)
// Contains parameters, keys, encoder, encryptor, evaluator
type ThresholdCKKS struct {
	Params ckks.Parameters // CKKS 公共参数 / CKKS public parameters

	PartyA *Party // 参与方 A（持有 SK 份额）/ Party A (holds SK share)
	PartyB *Party // 参与方 B（持有 SK 份额）/ Party B (holds SK share)

	PK  *rlwe.PublicKey           // 公钥 / Public key
	RLK *rlwe.RelinearizationKey // 重线性化密钥 / Relinearization key

	Encoder   *ckks.Encoder    // CKKS 编码器 / CKKS encoder
	Encryptor *rlwe.Encryptor  // 加密器 / Encryptor
	Evaluator *ckks.Evaluator  // CKKS 求值器（同态运算）/ CKKS evaluator (homomorphic ops)
}

////////////////////////////////////////////////////////////////////////////////
// BGV/BFV 加密环境 / BGV/BFV Encryption Environment
////////////////////////////////////////////////////////////////////////////////

// ThresholdBGV 阈值 BGV/BFV 加密环境（2 方）
// BFV 是 scale-invariant BGV 变体，使用整数精确加密
// Threshold BGV/BFV encryption environment (2-party)
// BFV is a scale-invariant BGV variant, uses exact integer encryption
type ThresholdBGV struct {
	Params bgv.Parameters // BGV/BFV 公共参数 / BGV/BFV public parameters

	PartyA *Party // 参与方 A / Party A
	PartyB *Party // 参与方 B / Party B

	PK  *rlwe.PublicKey           // 公钥 / Public key
	RLK *rlwe.RelinearizationKey // 重线性化密钥 / Relinearization key

	Encoder   *bgv.Encoder    // BGV 编码器 / BGV encoder
	Encryptor *rlwe.Encryptor  // 加密器 / Encryptor
	Evaluator *bgv.Evaluator  // BGV 求值器 / BGV evaluator
}

////////////////////////////////////////////////////////////////////////////////
// 共享类型 / Shared Types
////////////////////////////////////////////////////////////////////////////////

// Party 参与方结构，持有密钥份额
// Party structure, holds key share
type Party struct {
	Name string         // 参与方名称 / Party name
	SK   *rlwe.SecretKey // 密钥份额 / Secret key share
}

// SparseMatrix 稀疏矩阵（三元组存储：行、列、值）
// 非零值 Val: CKKS 用 float64，BFV 用整数存入 float64
// Sparse matrix in triplet format (row, col, value)
// Non-zero values: float64 for CKKS, integers stored as float64 for BFV
type SparseMatrix struct {
	Rows int      // 行数 / Row count
	Cols int      // 列数 / Column count
	Val  []float64 // 非零值列表 / Non-zero values
	Row  []int32  // 非零值行坐标 / Row coordinates
	Col  []int32  // 非零值列坐标 / Column coordinates
}

// Pair 一对匹配的索引（A 索引, B 索引）
// A matched pair of indices (A index, B index)
type Pair struct {
	AIndex int32 // A 中非零元素的位置索引 / Position index in matrix A
	BIndex int32 // B 中非零元素的位置索引 / Position index in matrix B
}

// ExpandedPair 扩展配对：带标志位的匹配对
// Expanded pair with a real/dummy flag
type ExpandedPair struct {
	AIndex int32 // A 索引（-1 表示 dummy）/ A index (-1 for dummy)
	BIndex int32 // B 索引（-1 表示 dummy）/ B index (-1 for dummy)
	Flag   bool  // true=真实匹配, false=dummy 填充 / true=real, false=dummy
}

// ExpandedMatch 扩展匹配路径：各矩阵 slot 索引
// Expanded match path: slot indices per matrix
type ExpandedMatch struct {
	Slots []int32 // 每个矩阵对应的 slot 索引 / Slot index per matrix
}

// ExpandedData 扩展匹配数据
// Expanded match data
type ExpandedData struct {
	Entries []ExpandedMatch // 扩展条目列表 / Expanded entries
	Flags   []bool          // 每条目的真实/dummy 标志 / Real/dummy flags
}

// PairHash 哈希索引 pair（不暴露明文 row_idx, col_idx）
// Hash-indexed pair (hides plaintext row_idx, col_idx)
type PairHash struct {
	RH string // 首矩阵行索引的 HMAC 哈希 (hmac of firstMat row_idx)
	CH string // 末矩阵列索引的 HMAC 哈希 (hmac of lastMat col_idx)
}

// ExpandedProLayer expanded_pro 的单层
// 每一层包含 (row_idx, col_idx) 频率 ≥ layerIdx 的 pair 的第 layerIdx 次出现
type ExpandedProLayer struct {
	Entries []ExpandedMatch // 该层的 expanded entries（只含 real entries）
	PairIdx []int           // 原始 expanded 索引（方便回溯 expanded.Flags / dummy 状态）
}

// ExpandedPro 按 pair 哈希索引频率分层的 expanded 结构
// 用 PairHash{RH, CH} 排序（确定性），避免明文维度信息泄漏
// Layer k 包含：real entries 中 freq(pairHash) ≥ k 的 pairHash 的第 k 次出现
// 层数 = max_freq（pairHash 的最大出现频率）
type ExpandedPro struct {
	Layers       []ExpandedProLayer // Layers[0] 是 Layer 1（freq≥1）
	PairHashKeys []PairHash         // pairHash 排序数组，PairHashKeys[pos] → pairHash → aggregated[pos]
	NumMatrices  int                // 参与乘法的矩阵数量
	TotalReal    int                // 所有层 entries 总数（应等于 real entries 数）
	MaxFreq      int                // 层数（= max pair freq）
}

// ExpandedHashMapping 扩展条目的哈希映射（用于验证对比）
// Hash mapping for expanded entries (used for verification)
type ExpandedHashMapping struct {
	RowHashes   []string // 行哈希值 / Row hashes
	ColHashes   []string // 列哈希值 / Column hashes
	Flags       []bool   // 真实/dummy 标志 / Real/dummy flags
	NumMatrices int      // 参与矩阵数量 / Number of matrices
}

// ReorderedMatrix 重排序后的矩阵（按 expanded 顺序排列的值、行、列）
// Reordered matrix (values/rows/cols in expanded order)
type ReorderedMatrix struct {
	Values []float64 // 重排序的值 / Reordered values
	Rows   []int32   // 重排序的行坐标 / Reordered row coordinates
	Cols   []int32   // 重排序的列坐标 / Reordered column coordinates
}

// KeyedHash 带密钥的哈希（用于索引哈希）
// Keyed hash for index hashing
type KeyedHash struct {
	Key []byte // 哈希密钥 / Hash key
}

// HashedMatrixIndices 矩阵索引的哈希表示
// Hashed representation of matrix indices
type HashedMatrixIndices struct {
	RowHashes []string // 行哈希列表 / Row hash list
	ColHashes []string // 列哈希列表 / Column hash list
}

// MatchPath 匹配路径（各矩阵的 slot 索引序列）
// Match path: sequence of slot indices per matrix
type MatchPath struct {
	Slots []int32 // slot 索引序列 / Slot index sequence
}

// EncryptedChunk 加密后的 chunk（分段密文列表）
// Encrypted chunk (list of segmented ciphertexts)
type EncryptedChunk struct {
	Ciphertexts []*rlwe.Ciphertext // 分段密文（每段对应一个 block）/ Segmented ciphertexts
	Length      int                 // 总有效长度（值的数量）/ Total effective length (value count)
}
