package main

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

////////////////////////////////////////////////////////////////////////////////
// 阈值 BGV/BFV 环境构造 / Threshold BGV/BFV Environment Construction
////////////////////////////////////////////////////////////////////////////////

// NewThresholdBGV2PartyWithDepth 创建一个 2 方阈值 BGV/BFV 环境
// BFV 是 scale-invariant BGV 变体，使用整数精确加密
// LogN=14 (16384 slots), PlaintextModulus=65537
// Create a 2-party threshold BGV/BFV environment (scale-invariant)
func NewThresholdBGV2PartyWithDepth(depth int) (*ThresholdBGV, error) {
	logQ := []int{50, 40, 40}
	logP := []int{61, 61}

	// 根据需求扩展 Q 链 / Extend Q chain as needed
	if depth > 0 {
		neededLevels := depth + 1
		for len(logQ) < neededLevels {
			logQ = append(logQ, 40)
		}
	}

	params, err := bgv.NewParametersFromLiteral(
		bgv.ParametersLiteral{
			LogN:             14,
			LogQ:             logQ,
			LogP:             logP,
			PlaintextModulus: 0x10001, // 65537
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new bgv params: %w", err)
	}

	kgen := bgv.NewKeyGenerator(params)
	partyASK := kgen.GenSecretKeyNew()
	partyBSK := kgen.GenSecretKeyNew()
	pk := kgen.GenPublicKeyNew(partyASK)
	rlk := kgen.GenRelinearizationKeyNew(partyASK)
	evkSet := rlwe.NewMemEvaluationKeySet(rlk)

	// BFV 变体: scale-invariant evaluator / BFV variant
	eval := bgv.NewEvaluator(params, evkSet, true)

	return &ThresholdBGV{
		Params:    params,
		PartyA:    &Party{Name: "PartyA", SK: partyASK},
		PartyB:    &Party{Name: "PartyB", SK: partyBSK},
		PK:        pk,
		RLK:       rlk,
		Encoder:   bgv.NewEncoder(params),
		Encryptor: bgv.NewEncryptor(params, pk),
		Evaluator: eval,
	}, nil
}

////////////////////////////////////////////////////////////////////////////////
// 编码/解码辅助 / Encoding / Decoding Helpers
////////////////////////////////////////////////////////////////////////////////

// float64ToInt64Slice 将 float64 切片转换为 int64 切片（BGV 编码需要）
// Convert float64 slice to int64 slice for BGV encoding
func float64ToInt64Slice(values []float64) []int64 {
	result := make([]int64, len(values))
	for i, v := range values {
		result[i] = int64(v)
	}
	return result
}

// int64ToFloat64Slice 将 int64 切片转换为 float64 切片
// Convert int64 slice to float64 slice
func int64ToFloat64Slice(values []int64) []float64 {
	result := make([]float64, len(values))
	for i, v := range values {
		result[i] = float64(v)
	}
	return result
}

// EncodePlainVectorAtLevelBGV 将明文向量编码为指定层级的 BGV 明文
// 用于 BFV 加密
// Encode plaintext vector to BGV plaintext at specified level
func EncodePlainVectorAtLevelBGV(env *ThresholdBGV, values []float64, level int) *rlwe.Plaintext {
	slots := env.Params.MaxSlots()
	intValues := make([]int64, slots)
	intVals := float64ToInt64Slice(values)
	copy(intValues, intVals)
	pt := bgv.NewPlaintext(env.Params, level)
	env.Encoder.Encode(intValues, pt)
	return pt
}

////////////////////////////////////////////////////////////////////////////////
// 加密 / Encryption
////////////////////////////////////////////////////////////////////////////////

// EncryptVectorBGV 加密一个明文向量（BGV/BFV 版本）
// Encrypt a plaintext vector (BGV/BFV version)
func EncryptVectorBGV(env *ThresholdBGV, values []float64, level int) *rlwe.Ciphertext {
	pt := EncodePlainVectorAtLevelBGV(env, values, level)
	ct, err := env.Encryptor.EncryptNew(pt)
	if err != nil {
		panic(fmt.Sprintf("bgv encrypt vector: %v", err))
	}
	return ct
}

// encryptReorderedChunkBGV 加密一个重排序 chunk 的所有值（BGV/BFV 版本，单线程）
// 将 values 按 slots 分块后逐块加密
// Encrypt all values of a reordered chunk (BGV/BFV, split by slots)
func encryptReorderedChunkBGV(env *ThresholdBGV, values []float64, rows, cols []int32) *EncryptedChunk {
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
		ct := EncryptVectorBGV(env, chunk, level)
		cts = append(cts, ct)
	}
	return &EncryptedChunk{Ciphertexts: cts, Length: n}
}

// EncryptReorderedChunkBGV 加密多个重排序 chunk（BGV/BFV 版本，串行）
// Encrypt multiple reordered chunks (BGV/BFV, serial)
func EncryptReorderedChunkBGV(env *ThresholdBGV, valuesList [][]float64) []*EncryptedChunk {
	n := len(valuesList)
	result := make([]*EncryptedChunk, n)
	for i := 0; i < n; i++ {
		result[i] = encryptReorderedChunkBGV(env, valuesList[i], nil, nil)
	}
	return result
}

////////////////////////////////////////////////////////////////////////////////
// 提取匹配标志 / Extract Match Flags
////////////////////////////////////////////////////////////////////////////////

// ExtractExpandedMatchFlagsBGV 在加密域中提取 expanded 条目的标志位（BGV/BFV 版本）
// Extract expanded match flags in encrypted domain (BGV/BFV version)
func ExtractExpandedMatchFlagsBGV(env *ThresholdBGV, expanded *ExpandedData) *rlwe.Ciphertext {
	n := len(expanded.Entries)
	flags := make([]float64, n)
	for i, isReal := range expanded.Flags {
		if isReal {
			flags[i] = 1
		} else {
			flags[i] = 0
		}
	}
	return EncryptVectorBGV(env, flags, env.Params.MaxLevel()-1)
}

////////////////////////////////////////////////////////////////////////////////
// 解密 / Decryption
////////////////////////////////////////////////////////////////////////////////

// DecryptVectorBGV 解密密文为明文向量（BGV/BFV 版本，返回 float64）
// Decrypt a ciphertext to plaintext vector (BGV/BFV, returns float64)
func DecryptVectorBGV(env *ThresholdBGV, ct *rlwe.Ciphertext) []float64 {
	decryptor := bgv.NewDecryptor(env.Params, env.PartyA.SK)
	pt := bgv.NewPlaintext(env.Params, ct.Level())
	decryptor.Decrypt(ct, pt) // BGV Decrypt 不返回 error
	slots := env.Params.MaxSlots()
	intData := make([]int64, slots)
	if err := env.Encoder.Decode(pt, intData); err != nil {
		panic(fmt.Sprintf("bgv decode: %v", err))
	}
	return int64ToFloat64Slice(intData)
}

////////////////////////////////////////////////////////////////////////////////
// Chunk 密文乘法 / Chunk Ciphertext Multiplication (BGV/BFV)
////////////////////////////////////////////////////////////////////////////////

// MultiplyEncryptedChunkBGV 对一个 chunk 内的加密 chunk 执行密文乘法链（BGV/BFV 版本，串行）
// BFV 使用 scale-invariant MulRelinNew
// Multiply encrypted chunks in a chunk (BGV/BFV, serial, scale-invariant)
func MultiplyEncryptedChunkBGV(env *ThresholdBGV, encryptedChunks []*EncryptedChunk) *EncryptedChunk {
	if len(encryptedChunks) == 0 {
		return nil
	}
	result := encryptedChunks[0]
	for i := 1; i < len(encryptedChunks); i++ {
		result = mulCiphertextsChunkBGV(env, result, encryptedChunks[i])
	}
	return result
}

// mulCiphertextsChunkBGV 对两个 EncryptedChunk 执行 block-by-block 密文乘法（BGV/BFV 版本，串行）
// Block-by-block ciphertext multiplication (BGV/BFV, serial, scale-invariant)
func mulCiphertextsChunkBGV(env *ThresholdBGV, a, b *EncryptedChunk) *EncryptedChunk {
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
			panic(fmt.Sprintf("BGV MulRelinNew block %d: %v", block, err))
		}
		resultCts[block] = ct
	}
	return &EncryptedChunk{Ciphertexts: resultCts, Length: n}
}

// AddCiphertextsChunkBGV 对两个 EncryptedChunk 执行 block-by-block 密文同态加法（BGV/BFV）
// Block-by-block ciphertext addition (BGV/BFV, serial)
func AddCiphertextsChunkBGV(env *ThresholdBGV, a, b *EncryptedChunk) *EncryptedChunk {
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
			panic(fmt.Sprintf("BGV AddNew block %d: %v", block, err))
		}
		resultCts[block] = ct
	}
	return &EncryptedChunk{Ciphertexts: resultCts, Length: n}
}
