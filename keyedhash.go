package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
// 用于后续匹配路径查找
// Hash row/col indices of sparse matrices for match path lookup
func HashSparseMatrices(matrices []*SparseMatrix, kh *KeyedHash) []HashedMatrixIndices {
	results := make([]HashedMatrixIndices, len(matrices))
	for i, mat := range matrices {
		results[i] = HashedMatrixIndices{
			RowHashes: HashIndices(mat.Row, kh),
			ColHashes: HashIndices(mat.Col, kh),
		}
	}
	return results
}
