package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

////////////////////////////////////////////////////////////////////////////////
// MatrixChainMult 支持 CKKS / BFV 两种 FHE 方案
//
// 参数:
//   dims:    矩阵维度列表，每个元素为 [rows, cols]
//   flags:   稠密向量标志列表，0=稀疏, 1=稠密
//   nnzRatio: 稀疏度系数（非零值数量 = nnzRatio × d, d=max(rows,cols)）
//   scheme:  FHE 方案选择（SchemeCKKS 或 SchemeBFV）
//
// 流程:
//   1. 生成矩阵 → 明文链乘 → 保存到磁盘
//   2. 初始化加密环境（CKKS 或 BFV）
//   3. 哈希映射 → 路径匹配 → 扩展 → 重排序
//   4. 加密 + 密文链乘 → 密文写入磁盘
//   5. 从磁盘读取密文 → 解密 → 明文写入磁盘
//   6. 对比解密结果与明文乘法结果
////////////////////////////////////////////////////////////////////////////////

func MatrixChainMult(dims [][2]int, flags []int, nnzRatio float64, scheme SchemeType) {
	if len(dims) != len(flags) {
		panic(fmt.Sprintf("dims length (%d) != flags length (%d)", len(dims), len(flags)))
	}

	n := len(dims)
	seed := int64(720250617)

	fmt.Println("======================================================================")
	fmt.Println("  Matrix Chain Multiplication (Dual-Scheme)")
	fmt.Println("======================================================================")
	fmt.Printf("  Scheme: %s\n", scheme)
	fmt.Printf("  Matrices: %d\n", n)
	for i := 0; i < n; i++ {
		flagStr := "sparse"
		if flags[i] == 1 {
			flagStr = "dense"
		}
		fmt.Printf("    [%d] %dx%d (%s)\n", i, dims[i][0], dims[i][1], flagStr)
	}
	fmt.Printf("  nnzRatio: %.1f\n", nnzRatio)
	fmt.Println("======================================================================")

	// ===== 创建输出目录 =====
	outputDir := "mcmat_output"
	os.RemoveAll(outputDir)
	os.MkdirAll(outputDir, 0755)

	// 密文归档子目录 / Subdirectory for ciphertext archives
	ctArchiveDir := filepath.Join(outputDir, "ciphertexts")
	os.MkdirAll(ctArchiveDir, 0755)

	// ===== Step 1: 生成矩阵 =====
	fmt.Println("\n[Step 1] 生成稀疏/稠密矩阵 ...")
	matrices := GenerateMatricesWithFlags(dims, flags, nnzRatio, seed, scheme)
	for i, mat := range matrices {
		fmt.Printf("  Matrix %d: %dx%d, NNZ=%d\n", i, mat.Rows, mat.Cols, len(mat.Val))
	}

	// ===== Step 1a: 明文链乘 → 保存到磁盘 =====
	fmt.Println("\n[Step 1a] 计算明文链乘 ...")
	plainResult := MultiplySparseMatrixChain(matrices)
	plainPath := filepath.Join(outputDir, "plaintext_result.gob")
	if err := SaveSparseMatrix(plainPath, plainResult); err != nil {
		panic(fmt.Errorf("save plaintext: %w", err))
	}
	fmt.Printf("  Plaintext result: %dx%d, NNZ=%d\n", plainResult.Rows, plainResult.Cols, len(plainResult.Val))
	fmt.Printf("  Saved to: %s\n", plainPath)

	// 释放明文结果
	plainResult = nil
	runtime.GC()

	// ===== Step 2: 初始化加密环境 =====
	fmt.Printf("\n[Step 2] 初始化 %s 加密环境 ...\n", scheme)

	// 根据方案创建不同的加密环境
	var ckksEnv *ThresholdCKKS
	var bgvEnv *ThresholdBGV
	var maxSlots int
	var maxLevel int
	var logN int

	switch scheme {
	case SchemeCKKS:
		var err error
		ckksEnv, err = NewThresholdCKKS2PartyWithDepth(n)
		if err != nil {
			panic(err)
		}
		maxSlots = ckksEnv.Params.MaxSlots()
		maxLevel = ckksEnv.Params.MaxLevel()
		logN = ckksEnv.Params.LogN()

	case SchemeBFV:
		var err error
		bgvEnv, err = NewThresholdBGV2PartyWithDepth(n)
		if err != nil {
			panic(err)
		}
		maxSlots = bgvEnv.Params.MaxSlots()
		maxLevel = bgvEnv.Params.MaxLevel()
		logN = bgvEnv.Params.LogN()

	default:
		panic(fmt.Sprintf("unknown scheme: %d", scheme))
	}

	fmt.Printf("  LogN=%d, Slots=%d, MaxLevel=%d\n", logN, maxSlots, maxLevel)

	// 生成 n+1 个独立哈希密钥（多密钥模式）
	// n matrices need n+1 distinct keyed hashes
	hks, err := NewKeyedHashes(n + 1)
	if err != nil {
		panic(err)
	}

	// ===== Step 3: 哈希映射 =====
	fmt.Println("\n[Step 3] 索引哈希映射 ...")
	hashedMatrices := HashSparseMatrices(matrices, hks)

	// ===== Step 4: 路径匹配 =====
	fmt.Println("\n[Step 4] 哈希路径匹配 ...")
	matches := FindAllChains(hashedMatrices)
	fmt.Printf("  Total Matches = %d\n", len(matches))
	hashedMatrices = nil
	runtime.GC()

	// ===== Step 5: 扩展匹配 =====
	fmt.Println("\n[Step 5] 扩展匹配 ...")
	nnzPerMatrix := make([]int, len(matrices))
	for i, mat := range matrices {
		nnzPerMatrix[i] = len(mat.Val)
	}
	origMatchCount := len(matches)
	expanded := ExpandMatches(matches, nnzPerMatrix)
	matches = nil
	runtime.GC()
	fmt.Printf("  Expanded entries = %d\n", len(expanded.Entries))
	expansionRatio := float64(len(expanded.Entries)) / float64(origMatchCount)
	fmt.Printf("  Expansion ratio = %.2f (expanded/matches = %d/%d)\n", expansionRatio, len(expanded.Entries), origMatchCount)

	realCnt, dummyCnt := 0, 0
	for _, f := range expanded.Flags {
		if f {
			realCnt++
		} else {
			dummyCnt++
		}
	}
	fmt.Printf("  Real: %d, Dummy: %d\n", realCnt, dummyCnt)

	// ===== Step 5a: Build ExpandedPro =====
	fmt.Println("\n[Step 5a] Build ExpandedPro (按 PairHash{RH, CH} 频率分层) ...")
	expandedPro := BuildExpandedPro(matrices, expanded, hks)
	fmt.Printf("  max_freq (层数) = %d\n", expandedPro.MaxFreq)
	fmt.Printf("  NumMatrices = %d\n", expandedPro.NumMatrices)
	fmt.Printf("  TotalReal (所有层 entries 总数) = %d\n", expandedPro.TotalReal)
	if expandedPro.TotalReal == realCnt {
		fmt.Printf("  ✓ TotalReal 等于 real entries 数 %d\n", realCnt)
	} else {
		fmt.Printf("  ✗ TotalReal (%d) != real entries (%d)\n", expandedPro.TotalReal, realCnt)
	}
	fmt.Println("  各层大小:")
	for li, layer := range expandedPro.Layers {
		fmt.Printf("    Layer %d (freq≥%d): %d entries\n", li+1, li+1, len(layer.Entries))
	}

	// 释放 expanded 原始结构
	expanded = nil
	runtime.GC()

	// ===== Step 6: 分层重排序 =====
	fmt.Println("\n[Step 6] 分层重排序非零值 ...")
	type LayerReordered struct {
		MatrixVals [][]float64
		NumEntries int
	}
	layersReordered := make([]LayerReordered, expandedPro.MaxFreq)
	for li, layer := range expandedPro.Layers {
		nEntries := len(layer.Entries)
		vals := make([][]float64, n)
		for mi := 0; mi < n; mi++ {
			vals[mi] = make([]float64, nEntries)
		}
		for ei, e := range layer.Entries {
			for mi := 0; mi < n; mi++ {
				vals[mi][ei] = matrices[mi].Val[int(e.Slots[mi])]
			}
		}
		layersReordered[li] = LayerReordered{MatrixVals: vals, NumEntries: nEntries}
		fmt.Printf("  Layer %d: %d entries, per-matrix len=%d\n", li+1, nEntries, len(vals[0]))
	}

	// ===== Step 7: pairHash → 聚合位置 映射 =====
	fmt.Println("\n[Step 7] 构建 PairHash → 聚合位置 映射（来自 BuildExpandedPro 排序）...")

	// 直接用 expandedPro.PairHashKeys 构建 pairToAggPos
	// PairHashKeys[pos] = PairHash{RH, CH}，所以 pairToAggPos[PairHash] = pos
	pairToAggPos := make(map[PairHash]int, len(expandedPro.PairHashKeys))
	for pos, ph := range expandedPro.PairHashKeys {
		pairToAggPos[ph] = pos
	}
	aggSize := len(expandedPro.PairHashKeys)
	fmt.Printf("  聚合位置数 (unique pairHashes): %d\n", aggSize)

	var memSL runtime.MemStats
	runtime.ReadMemStats(&memSL)
	fmt.Printf("  Go Alloc: %.1f MB\n", float64(memSL.Alloc)/(1024*1024))

	matrices = nil
	runtime.GC()
	debug.FreeOSMemory()
	var memS runtime.MemStats
	runtime.ReadMemStats(&memS)
	fmt.Printf("  Go Alloc=%.1f MB after release\n", float64(memS.Alloc)/(1024*1024))

	// ===== 密文数量对比：原始 expanded vs expandedPro 各层独立加密 =====
	fmt.Println("\n===== 密文数量对比 =====")
	origTotalEntries := expandedPro.TotalReal // = 所有层 real entries 总和 = 4,087,417
	// 计算各层 blocks
	totalProBlocks := 0
	for _, layer := range expandedPro.Layers {
		b := (len(layer.Entries) + maxSlots - 1) / maxSlots
		if b < 1 {
			b = 1
		}
		totalProBlocks += b
	}
	// 原始 expanded 单列加密（real entries 直接打包，不分层）
	origExpandedBlocks := (origTotalEntries + maxSlots - 1) / maxSlots
	if origExpandedBlocks < 1 {
		origExpandedBlocks = 1
	}
	fmt.Printf("  maxSlots (slot 数):          %d\n", maxSlots)
	fmt.Printf("  expandedPro 各层 real entries:\n")
	for li, layer := range expandedPro.Layers {
		b := (len(layer.Entries) + maxSlots - 1) / maxSlots
		if b < 1 {
			b = 1
		}
		fmt.Printf("    Layer %d: %d entries → %d blocks\n", li+1, len(layer.Entries), b)
	}
	fmt.Printf("  ─────────────────────────────────\n")
	fmt.Printf("  expandedPro 各层独立加密总 blocks:  %d\n", totalProBlocks)
	fmt.Printf("  原始 expanded 单列加密总 blocks:    %d\n", origExpandedBlocks)
	fmt.Printf("  差值 (Pro - 原始):                  %+d blocks (%+.2f%%)\n",
		totalProBlocks-origExpandedBlocks,
		float64(totalProBlocks-origExpandedBlocks)/float64(origExpandedBlocks)*100)
	fmt.Printf("  (最终密文数 = blocks，每层独立链乘 → 每层输出 blocks 个 CT)\n")

	// ===== Step 8: 跨 chunk 分层加密 + 同态加聚合 =====
	fmt.Println("\n[Step 8] 跨 chunk 分层加密 + 同态加聚合 ...")

	// 最大 block 数 = Layer 1 的 block 数（Layer 1 实体最多）
	maxLayer := expandedPro.Layers[0]
	maxBlocks := (len(maxLayer.Entries) + maxSlots - 1) / maxSlots
	if maxBlocks < 1 {
		maxBlocks = 1
	}
	fmt.Printf("  最大 block 数 (Layer 1): %d blocks\n", maxBlocks)
	fmt.Printf("  各层实际 blocks:\n")
	for li, layer := range expandedPro.Layers {
		b := (len(layer.Entries) + maxSlots - 1) / maxSlots
		if b < 1 {
			b = 1
		}
		fmt.Printf("    Layer %d: %d entries → %d blocks\n", li+1, len(layer.Entries), b)
	}
	fmt.Printf("  聚合后最终密文数: %d blocks（仅 Layer 1 大小）\n", maxBlocks)

	// 按 chunkIdx 遍历：每个 chunkIdx 处有实体的层都加密+链乘→同态加
	tEncTime := 0.0
	tMulTime := 0.0
	tAddTime := 0.0

	aggDir := filepath.Join(ctArchiveDir, "aggregated")
	os.RemoveAll(aggDir)
	if err := os.MkdirAll(aggDir, 0755); err != nil {
		panic(fmt.Errorf("create agg dir: %w", err))
	}

	for chunkIdx := 0; chunkIdx < maxBlocks; chunkIdx++ {
		valStart := chunkIdx * maxSlots
		valEnd := valStart + maxSlots

		// 收集该 chunk 有实体的层 → 每层加密+链乘
		tChunkStart := time.Now()
		var aggResult *EncryptedChunk

		for li, layer := range expandedPro.Layers {
			layerEntries := len(layer.Entries)
			if valStart >= layerEntries {
				continue // 该层此 chunk 无实体
			}
			thisEnd := valEnd
			if thisEnd > layerEntries {
				thisEnd = layerEntries
			}

			// 切 chunk
			chunkValues := make([][]float64, n)
			for mi := 0; mi < n; mi++ {
				chunkValues[mi] = layersReordered[li].MatrixVals[mi][valStart:thisEnd]
			}

			tEnc0 := time.Now()
			var encryptedChunk []*EncryptedChunk
			switch scheme {
			case SchemeCKKS:
				encryptedChunk = EncryptReorderedChunkCKKS(ckksEnv, chunkValues)
			case SchemeBFV:
				encryptedChunk = EncryptReorderedChunkBGV(bgvEnv, chunkValues)
			}
			tEncTime += time.Since(tEnc0).Seconds()

			tMul0 := time.Now()
			var layerResult *EncryptedChunk
			switch scheme {
			case SchemeCKKS:
				layerResult = MultiplyEncryptedChunkCKKS(ckksEnv, encryptedChunk)
			case SchemeBFV:
				layerResult = MultiplyEncryptedChunkBGV(bgvEnv, encryptedChunk)
			}
			tMulTime += time.Since(tMul0).Seconds()

			// 同态加到 aggResult
			tAdd0 := time.Now()
			switch scheme {
			case SchemeCKKS:
				aggResult = AddCiphertextsChunkCKKS(ckksEnv, aggResult, layerResult)
			case SchemeBFV:
				aggResult = AddCiphertextsChunkBGV(bgvEnv, aggResult, layerResult)
			}
			tAddTime += time.Since(tAdd0).Seconds()

			for i := range encryptedChunk {
				encryptedChunk[i] = nil
			}
			encryptedChunk = nil
			layerResult = nil
		}

		// 存盘聚合密文
		if aggResult != nil {
			archivePath := filepath.Join(aggDir, fmt.Sprintf("chunk_%04d.bin", chunkIdx))
			if err := SaveCiphertextArchive(archivePath, aggResult.Ciphertexts); err != nil {
				panic(fmt.Errorf("save agg ct: %w", err))
			}
		}
		fmt.Printf("  chunk %d/%d: done in %.3fs (layers with data)\n",
			chunkIdx+1, maxBlocks, time.Since(tChunkStart).Seconds())
	}

	layersReordered = nil
	runtime.GC()

	fmt.Printf("\n  Total encrypt: %.3fs, Total mul: %.3fs, Total add: %.3fs\n",
		tEncTime, tMulTime, tAddTime)
	fmt.Printf("  Aggregated ciphertexts: %d blocks in %s/\n", maxBlocks, aggDir)

	// ===== Step 9: 解密聚合密文（一次性，49 次）=====
	fmt.Println("\n[Step 9] 解密聚合密文 ...")

	layer1Entries := len(expandedPro.Layers[0].Entries) // 394,266
	aggregated := make([]float64, layer1Entries)

	var paramsForLoad rlwe.ParameterProvider
	switch scheme {
	case SchemeCKKS:
		paramsForLoad = ckksEnv.Params
	case SchemeBFV:
		paramsForLoad = bgvEnv.Params
	}

	ctFiles, err := filepath.Glob(filepath.Join(aggDir, "chunk_*.bin"))
	if err != nil {
		panic(err)
	}
	sort.Strings(ctFiles)
	fmt.Printf("  聚合密文 chunks: %d\n", len(ctFiles))

	valOffset := 0
	for cfIdx, cf := range ctFiles {
		cts, err := LoadCiphertextArchive(cf, paramsForLoad)
		if err != nil {
			panic(err)
		}
		for _, ct := range cts {
			var values []float64
			switch scheme {
			case SchemeCKKS:
				values = DecryptVector(ckksEnv, ct)
			case SchemeBFV:
				values = DecryptVectorBGV(bgvEnv, ct)
			}
			remaining := layer1Entries - valOffset
			if remaining <= 0 {
				break
			}
			if len(values) > remaining {
				values = values[:remaining]
			}
			copy(aggregated[valOffset:valOffset+len(values)], values)
			valOffset += len(values)
		}
		fmt.Printf("    chunk %d/%d: decrypted %d values (offset=%d)\n", cfIdx+1, len(ctFiles), valOffset, valOffset)
	}

	aggPath := filepath.Join(outputDir, "aggregated_values.bin")
	os.Remove(aggPath)
	if err := AppendFloat64SliceBinary(aggPath, aggregated); err != nil {
		panic(fmt.Errorf("save agg: %w", err))
	}
	fmt.Printf("\n  Aggregated values: %d entries saved to %s\n", len(aggregated), aggPath)

	// ===== 索引对应链展示 =====
	fmt.Println("\n===== 解密结果索引对应链 =====")
	fmt.Println("  解密 aggregated[pos] 的 pos → 对应关系:")
	fmt.Println("    pos (数组下标)")
	fmt.Println("      → PairHash{RH, CH}  (来自 BuildExpandedPro 的 pairHash 排序)")
	fmt.Println("          pairHash 排序规则: freq DESC → RH ASC → CH ASC")
	fmt.Println("            RH = hks[0].HashIndex(明文首矩阵行索引)")
	fmt.Println("            CH = hks[n].HashIndex(明文末矩阵列索引)")
	fmt.Println()
	fmt.Println("  前 10 个位置的完整对应链:")

	for pos := 0; pos < 10 && pos < len(expandedPro.PairHashKeys); pos++ {
		ph := expandedPro.PairHashKeys[pos]
		aggVal := aggregated[pos]
		fmt.Printf("    aggregated[%06d] → PairHash{RH=%s.., CH=%s..} → value=%.6f\n",
			pos, ph.RH[:16], ph.CH[:16], aggVal)
	}

	ckksEnv = nil
	bgvEnv = nil
	runtime.GC()
	debug.FreeOSMemory()

	// ===== Step 10: 按 PairHash 匹配对比聚合结果与明文 =====
	fmt.Println("\n[Step 10] PairHash 匹配对比聚合结果与明文乘法结果 ...")

	plainResult, err = LoadSparseMatrix(plainPath)
	if err != nil {
		panic(err)
	}
	fmt.Printf("  明文 Result: %dx%d, NNZ=%d\n", plainResult.Rows, plainResult.Cols, len(plainResult.Val))

	// 明文: PairHash → 非零值（已聚合）
	plainMap := make(map[PairHash]float64, len(plainResult.Val))
	for i, v := range plainResult.Val {
		plainMap[PairHash{
			RH: hks[0].HashIndex(int(plainResult.Row[i])),
			CH: hks[n].HashIndex(int(plainResult.Col[i])),
		}] += v
	}
	fmt.Printf("  明文 PairHash map (非零): %d pairs\n", len(plainMap))

	// 聚合: PairHash → agg 值（直接从 pairToAggPos，key 就是 PairHash）
	aggMap := make(map[PairHash]float64, len(aggregated))
	aggZeroCount := 0       // 聚合结果中值 ≈ 0 的 pair 数
	plainCoveredCount := 0  // 明文非零 pair 被聚合覆盖的数量
	plainMissingInAgg := 0  // 明文非零 pair 但聚合不存在的数量
	extraPairsAgg := 0      // 聚合中有但明文没有的 pair 数
	var extraPairSamples []string
	var zeroPairSamples []string

	for pk, pos := range pairToAggPos {
		val := aggregated[pos]
		aggMap[pk] = val

		if math.Abs(val) < 0.01 {
			aggZeroCount++
			if len(zeroPairSamples) < 3 {
				zeroPairSamples = append(zeroPairSamples, fmt.Sprintf("    PairHash{RH=%s.., CH=%s..} agg_val=%.8f", pk.RH[:12], pk.CH[:12], val))
			}
		}

		if _, ok := plainMap[pk]; ok {
			plainCoveredCount++
		} else {
			extraPairsAgg++
			if len(extraPairSamples) < 3 {
				extraPairSamples = append(extraPairSamples, fmt.Sprintf("    PairHash{RH=%s.., CH=%s..} agg_val=%.8f (明文不存在)", pk.RH[:12], pk.CH[:12], val))
			}
		}
	}

	// 检查明文非零 pair 是否全部被聚合覆盖
	for hp := range plainMap {
		if _, ok := aggMap[hp]; !ok {
			plainMissingInAgg++
		}
	}

	fmt.Printf("\n  === dummy/零元素分析 ===\n")
	fmt.Printf("  聚合总 pair 数:              %d\n", len(aggregated))
	fmt.Printf("  明文非零 pair 数:            %d\n", len(plainMap))
	fmt.Printf("  聚合中值 ≈ 0 的 pair 数:      %d\n", aggZeroCount)
	fmt.Printf("    这些 0 pair 的来源:        （BuildExpandedPro 只处理 real entries，不含 dummy）\n")
	fmt.Printf("  明文 pair 被聚合覆盖:        %d / %d\n", plainCoveredCount, len(plainMap))
	fmt.Printf("  明文 pair 缺失于聚合:        %d\n", plainMissingInAgg)
	fmt.Printf("  聚合有但明文没有 (extra):     %d\n", extraPairsAgg)
	if len(zeroPairSamples) > 0 {
		fmt.Printf("  值≈0 样例:\n")
		for _, s := range zeroPairSamples {
			fmt.Println(s)
		}
	}
	if len(extraPairSamples) > 0 {
		fmt.Printf("  extra pair 样例:\n")
		for _, s := range extraPairSamples {
			fmt.Println(s)
		}
	}

	// 对比
	matchCount := 0
	mismatchCount := 0
	maxDiff := 0.0
	var mismatches []string
	for hp, plainVal := range plainMap {
		aggVal, ok := aggMap[hp]
		if !ok {
			mismatchCount++
			continue
		}
		diff := math.Abs(plainVal - aggVal)
		if diff > 0.01 {
			mismatchCount++
			if diff > maxDiff {
				maxDiff = diff
			}
			if len(mismatches) < 5 {
				mismatches = append(mismatches, fmt.Sprintf("  diff=%.6f pair plain=%.6f agg=%.6f",
					diff, plainVal, aggVal))
			}
		} else {
			matchCount++
		}
	}

	fmt.Printf("\n  === 对比结果 ===\n")
	fmt.Printf("  明文非零 pair → 全部被聚合覆盖?  %s\n",
		map[bool]string{true: "✓ YES", false: "✗ NO"}[plainMissingInAgg == 0])
	fmt.Printf("  聚合 extra pair (明文没有):     %s\n",
		map[bool]string{true: "✓ 0 个 (无 dummy pair 泄漏)", false: fmt.Sprintf("%d 个", extraPairsAgg)}[extraPairsAgg == 0])
	fmt.Printf("  聚合 0 值 pair:                 %s\n",
		map[bool]string{true: "✓ 0 个 (无 dummy 零值)", false: fmt.Sprintf("%d 个", aggZeroCount)}[aggZeroCount == 0])
	fmt.Printf("  匹配:          %d / %d\n", matchCount, len(plainMap))
	fmt.Printf("  不匹配:        %d\n", mismatchCount)
	fmt.Printf("  最大绝对差:    %.8f\n", maxDiff)
	if mismatchCount == 0 && extraPairsAgg == 0 && plainMissingInAgg == 0 {
		fmt.Println("  ✓✓✓ 全部覆盖，无泄漏，无零值！聚合结果与明文乘法结果完全一致！")
	} else if mismatchCount > 0 {
		fmt.Println("  样例不匹配:")
		for _, m := range mismatches {
			fmt.Println(m)
		}
	}
	fmt.Printf("\n  Aggregated ciphertexts: %d blocks in %s/\n", maxBlocks, aggDir)

}

// getSystemAvailableMB 简化实现，返回固定值
func getSystemAvailableMB() float64 {
	return 4096
}

// computeChunkBlocks 根据可用内存动态确定 chunk 内 block 数
func computeChunkBlocks(
	scheme SchemeType,
	ckksEnv *ThresholdCKKS,
	bgvEnv *ThresholdBGV,
	numMatrices int,
	totalBlocks int,
) int {
	const (
		memorySafetyFactor = 3.0
		minSystemMemoryMB  = 2048.0
	)

	var degree int
	switch scheme {
	case SchemeCKKS:
		degree = ckksEnv.Params.N()
	case SchemeBFV:
		degree = bgvEnv.Params.N()
	}
	perCTBytes := int64(degree) * 8
	perChunkCTMemory := int64(float64(perCTBytes) * (1 + memorySafetyFactor))

	systemAvailableMB := getSystemAvailableMB()
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	goHeapMB := float64(memStats.HeapAlloc) / (1024 * 1024)

	availableBytes := int64((systemAvailableMB - minSystemMemoryMB - goHeapMB) * 1024 * 1024)
	if availableBytes < int64(256*1024*1024) {
		availableBytes = int64(256 * 1024 * 1024)
	}

	ciphertextsPerChunk := int64(numMatrices)
	perChunkBytes := perChunkCTMemory * ciphertextsPerChunk

	maxChunkBlocks := int64(1)
	if perChunkBytes > 0 {
		maxChunkBlocks = availableBytes / perChunkBytes
	}
	if maxChunkBlocks < 1 {
		maxChunkBlocks = 1
	}
	if int(maxChunkBlocks) > totalBlocks {
		maxChunkBlocks = int64(totalBlocks)
	}

	perCTMB := float64(perCTBytes) / (1024 * 1024)
	perChunkMB := float64(perChunkBytes) / (1024 * 1024)
	fmt.Printf("  Memory estimate: per-CT=%.1fMB, per-chunk=%.1fMB\n", perCTMB, perChunkMB)
	fmt.Printf("  Available=%.1fMB, Go heap=%.1fMB -> chunkBlocks=%d\n",
		systemAvailableMB, goHeapMB, maxChunkBlocks)
	return int(maxChunkBlocks)
}
