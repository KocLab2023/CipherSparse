package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// NewKeyedHash 生成一个新的带密钥哈希（随机 256 位密钥）
// Generate a new keyed hash with a random 256-bit key
func NewKeyedHash() (*KeyedHash, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &KeyedHash{Key: key}, nil
}

// NewKeyedHashes 批量生成 n 个独立的带密钥哈希
// Generate n independent keyed hashes
func NewKeyedHashes(n int) ([]*KeyedHash, error) {
	hashes := make([]*KeyedHash, n)
	for i := 0; i < n; i++ {
		kh, err := NewKeyedHash()
		if err != nil {
			return nil, err
		}
		hashes[i] = kh
	}
	return hashes, nil
}

////////////////////////////////////////////////////////////////////////////////
// 索引哈希 / Index Hashing
////////////////////////////////////////////////////////////////////////////////

// HashIndex 将整数索引哈希为十六进制字符串
// 用于避免明文暴露矩阵维度信息
// Hash an integer index to a hex string (prevents leaking matrix dimensions)
func (kh *KeyedHash) HashIndex(index int) string {
	h := hmac.New(sha256.New, kh.Key)
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(index))
	h.Write(buf)
	return hex.EncodeToString(h.Sum(nil))
}

// HashIndices 批量哈希 int32 索引数组
// Batch-hash an int32 index array
func HashIndices(indices []int32, kh *KeyedHash) []string {
	hashes := make([]string, len(indices))
	for i, idx := range indices {
		hashes[i] = kh.HashIndex(int(idx))
	}
	return hashes
}

// HashSparseMatrices 对稀疏矩阵的行/列索引做哈希
// 支持多密钥模式：n 个矩阵需要 n+1 个密钥 hk[0..n]
//   - 矩阵 i 的行索引使用 hk[i]
//   - 矩阵 i 的列索引使用 hk[i+1]（与矩阵 i+1 的行索引共用同一密钥）
// 用于后续匹配路径查找
// Hash row/col indices of sparse matrices for match path lookup
// Multi-key mode: n matrices need n+1 keys hk[0..n]
//   - Row indices of matrix i use hk[i]
//   - Col indices of matrix i use hk[i+1] (shared with row of matrix i+1)
func HashSparseMatrices(matrices []*SparseMatrix, hks []*KeyedHash) []HashedMatrixIndices {
	n := len(matrices)
	if len(hks) != n+1 {
		panic(fmt.Sprintf("HashSparseMatrices: expected %d keys for %d matrices, got %d", n+1, n, len(hks)))
	}
	results := make([]HashedMatrixIndices, n)
	for i, mat := range matrices {
		results[i] = HashedMatrixIndices{
			RowHashes: HashIndices(mat.Row, hks[i]),
			ColHashes: HashIndices(mat.Col, hks[i+1]),
		}
	}
	return results
}
