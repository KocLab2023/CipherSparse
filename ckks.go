package main

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

////////////////////////////////////////////////////////////////////////////////
// 阈值 CKKS 环境构造 / Threshold CKKS Environment Construction
////////////////////////////////////////////////////////////////////////////////

// NewThresholdCKKS2PartyWithDepth 创建一个 2 方阈值 CKKS 环境
// 参数: LogN=14 (8192 slots), Q 链提供足够的乘法深度
// depth: 所需乘法深度（决定 Q 链长度）
// Create a 2-party threshold CKKS environment
func NewThresholdCKKS2PartyWithDepth(depth int) (*ThresholdCKKS, error) {
	logQ := []int{53, 45, 45, 45, 45}
	logP := []int{61, 61}

	// 根据需求扩展 Q 链 / Extend Q chain as needed
	if depth > 0 {
		neededLevels := depth + 2
		for len(logQ) < neededLevels {
			logQ = append(logQ, 45)
		}
	}

	params, err := ckks.NewParametersFromLiteral(
		ckks.ParametersLiteral{
			LogN:            14,
			LogQ:            logQ,
			LogP:            logP,
			LogDefaultScale: 45,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new ckks params: %w", err)
	}

	kgen := ckks.NewKeyGenerator(params)
	partyASK := kgen.GenSecretKeyNew()
	partyBSK := kgen.GenSecretKeyNew()
	pk := kgen.GenPublicKeyNew(partyASK)
	rlk := kgen.GenRelinearizationKeyNew(partyASK)
	evkSet := rlwe.NewMemEvaluationKeySet(rlk)
	enc := ckks.NewEncryptor(params, pk)
	_ = partyBSK
	eval := ckks.NewEvaluator(params, evkSet)

	return &ThresholdCKKS{
		Params:    params,
		PartyA:    &Party{Name: "PartyA", SK: partyASK},
		PartyB:    &Party{Name: "PartyB", SK: partyBSK},
		PK:        pk,
		RLK:       rlk,
		Encoder:   ckks.NewEncoder(params),
		Encryptor: enc,
		Evaluator: eval,
	}, nil
}

////////////////////////////////////////////////////////////////////////////////
// 编码/解码 / Encoding / Decoding
////////////////////////////////////////////////////////////////////////////////

// EncodePlainVectorAtLevel 将明文向量编码为指定层级的 CKKS 明文
// Encode a plaintext vector to CKKS plaintext at specified level
func EncodePlainVectorAtLevel(env *ThresholdCKKS, values []float64, level int) *rlwe.Plaintext {
	slots := env.Params.MaxSlots()
	data := make([]float64, slots)
	copy(data, values)
	pt := ckks.NewPlaintext(env.Params, level)
	pt.MetaData.Scale = env.Params.DefaultScale()
	env.Encoder.Encode(data, pt)
	return pt
}

////////////////////////////////////////////////////////////////////////////////
// 加密 / Encryption
////////////////////////////////////////////////////////////////////////////////

// EncryptVector 加密一个明文向量，返回密文
// Encrypt a plaintext vector
func EncryptVector(env *ThresholdCKKS, values []float64, level int) *rlwe.Ciphertext {
	pt := EncodePlainVectorAtLevel(env, values, level)
	ct, err := env.Encryptor.EncryptNew(pt)
	if err != nil {
		panic(fmt.Sprintf("encrypt vector: %v", err))
	}
	return ct
}

// encryptReorderedChunkCKKS 加密一个重排序 chunk 的所有值（CKKS 版本，单线程）
// 将 values 按 slots 分块后逐块加密
// Encrypt all values of a reordered chunk (CKKS, single-threaded, split by slots)
func encryptReorderedChunkCKKS(env *ThresholdCKKS, values []float64, rows, cols []int32) *EncryptedChunk {
	n := len(values)
	slots := env.Params.MaxSlots()
	level := env.Params.MaxLevel() - 1
	numBlocks := (n + slots - 1) / slots
	cts := make([]*rlwe.Ciphertext, 0, numBlocks)

	for block := 0; block < numBlocks; block++ {
		start := block * slots
		end := start + slots
		if end > n {
			end = n
		}
		chunk := make([]float64, slots)
		copy(chunk, values[start:end])
		ct := EncryptVector(env, chunk, level)
		cts = append(cts, ct)
	}
	return &EncryptedChunk{Ciphertexts: cts, Length: n}
}

// EncryptReorderedChunkCKKS 加密多个重排序 chunk（CKKS 版本，串行）
// Encrypt multiple reordered chunks (CKKS, serial)
func EncryptReorderedChunkCKKS(env *ThresholdCKKS, valuesList [][]float64) []*EncryptedChunk {
	n := len(valuesList)
	result := make([]*EncryptedChunk, n)
	for i := 0; i < n; i++ {
		result[i] = encryptReorderedChunkCKKS(env, valuesList[i], nil, nil)
	}
	return result
}

////////////////////////////////////////////////////////////////////////////////
// 提取匹配标志 / Extract Match Flags
////////////////////////////////////////////////////////////////////////////////

// ExtractExpandedMatchFlags 在加密域中提取 expanded 条目的标志位
// 真实标志位加密为密文，用于后续同态计算
// Extract expanded match flags in encrypted domain
func ExtractExpandedMatchFlags(env *ThresholdCKKS, expanded *ExpandedData) *rlwe.Ciphertext {
	n := len(expanded.Entries)
	flags := make([]float64, n)
	for i, isReal := range expanded.Flags {
		if isReal {
			flags[i] = 1
		} else {
			flags[i] = 0
		}
	}
	return EncryptVector(env, flags, env.Params.MaxLevel()-1)
}

////////////////////////////////////////////////////////////////////////////////
// 解密 / Decryption
////////////////////////////////////////////////////////////////////////////////

// DecryptVector 解密密文为明文向量（float64）
// Decrypt a ciphertext to plaintext vector (float64)
func DecryptVector(env *ThresholdCKKS, ct *rlwe.Ciphertext) []float64 {
	decryptor := ckks.NewDecryptor(env.Params, env.PartyA.SK)
	pt := ckks.NewPlaintext(env.Params, ct.Level())
	decryptor.Decrypt(ct, pt) // CKKS Decrypt 不返回 error
	slots := env.Params.MaxSlots()
	data := make([]float64, slots)
	if err := env.Encoder.Decode(pt, data); err != nil {
		panic(fmt.Sprintf("decode: %v", err))
	}
	return data
}

////////////////////////////////////////////////////////////////////////////////
// Chunk 密文乘法 / Chunk Ciphertext Multiplication
////////////////////////////////////////////////////////////////////////////////

// MultiplyEncryptedChunkCKKS 对一个 chunk 内的加密 chunk 执行密文乘法链（CKKS 版本，串行）
// encryptedChunks[0] × encryptedChunks[1] × ... × encryptedChunks[n-1]
// Multiply encrypted chunks in a chunk (CKKS, chain multiplication, serial)
func MultiplyEncryptedChunkCKKS(env *ThresholdCKKS, encryptedChunks []*EncryptedChunk) *EncryptedChunk {
	if len(encryptedChunks) == 0 {
		return nil
	}
	result := encryptedChunks[0]
	for i := 1; i < len(encryptedChunks); i++ {
		result = mulCiphertextsChunkCKKS(env, result, encryptedChunks[i])
	}
	return result
}

// mulCiphertextsChunkCKKS 对两个 EncryptedChunk 执行 block-by-block 密文乘法（CKKS 版本，串行）
// Block-by-block ciphertext multiplication (CKKS, serial)
func mulCiphertextsChunkCKKS(env *ThresholdCKKS, a, b *EncryptedChunk) *EncryptedChunk {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	numBlocks := len(a.Ciphertexts)
	n := a.Length
	resultCts := make([]*rlwe.Ciphertext, numBlocks)
	for block := 0; block < numBlocks; block++ {
		ct, err := env.Evaluator.MulRelinNew(a.Ciphertexts[block], b.Ciphertexts[block])
		if err != nil {
			panic(fmt.Sprintf("CKKS MulRelinNew block %d: %v", block, err))
		}
		resultCts[block] = ct
	}
	return &EncryptedChunk{Ciphertexts: resultCts, Length: n}
}

// AddCiphertextsChunkCKKS 对两个 EncryptedChunk 执行 block-by-block 密文同态加法（CKKS）
// Block-by-block ciphertext addition (CKKS, serial)
func AddCiphertextsChunkCKKS(env *ThresholdCKKS, a, b *EncryptedChunk) *EncryptedChunk {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	numBlocks := len(a.Ciphertexts)
	n := a.Length
	resultCts := make([]*rlwe.Ciphertext, numBlocks)
	for block := 0; block < numBlocks; block++ {
		ct, err := env.Evaluator.AddNew(a.Ciphertexts[block], b.Ciphertexts[block])
		if err != nil {
			panic(fmt.Sprintf("CKKS AddNew block %d: %v", block, err))
		}
		resultCts[block] = ct
	}
	return &EncryptedChunk{Ciphertexts: resultCts, Length: n}
}
