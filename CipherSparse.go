package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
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

	// ===== Step 6: 重排序 =====
	fmt.Println("\n[Step 6] 重排序非零值 ...")
	reordered := ReorderMatricesByExpanded(matrices, expanded)
	for i, vals := range reordered {
		fmt.Printf("  Reordered[%d] length = %d\n", i, len(vals))
	}

	// 保存每个 expanded entry 的 slots 信息用于诊断
	type entrySlots struct {
		slots []int32
	}
	entrySlotsList := make([]entrySlots, len(expanded.Entries))
	for i, e := range expanded.Entries {
		entrySlotsList[i] = entrySlots{slots: e.Slots}
	}

	// ===== Step 7: 构建哈希映射（去重优化） =====
	fmt.Println("\n[Step 7] 构建哈希映射（去重优化） ...")

	// 优化: 先收集所有唯一的行/列索引，去重后一次性计算哈希
	// 原始实现对每个 entry 都调用 HashIndex (HMAC-SHA256)，3.5M 条目 = 7M 次哈希
	// 优化后: 仅对唯一的 d 个行和 d 个列各哈希一次 (d=1024 时仅 2048 次)
	// Optimization: deduplicate unique row/col values before hashing
	// Original: HashIndex per entry (3.5M entries = 7M HMAC ops)
	// Optimized: HashIndex only once per unique value (d rows + d cols)

	firstMat := matrices[0]
	lastMat := matrices[n-1]

	// 收集所有唯一的行索引（来自首矩阵）和列索引（来自末矩阵）
	// Collect unique row values (from first matrix) and col values (from last matrix)
	rowSet := make(map[int32]struct{}, len(expanded.Entries))
	colSet := make(map[int32]struct{}, len(expanded.Entries))
	for _, e := range expanded.Entries {
		rowSet[firstMat.Row[e.Slots[0]]] = struct{}{}
		colSet[lastMat.Col[e.Slots[n-1]]] = struct{}{}
	}

	// 一次性计算所有唯一值的哈希
	// Compute hashes for unique values once
	// Multi-key: first-matrix rows use hks[0], last-matrix cols use hks[n]
	rowHashCache := make(map[int32]string, len(rowSet))
	for rv := range rowSet {
		rowHashCache[rv] = hks[0].HashIndex(int(rv))
	}
	colHashCache := make(map[int32]string, len(colSet))
	for cv := range colSet {
		colHashCache[cv] = hks[n].HashIndex(int(cv))
	}
	fmt.Printf("  Unique rows=%d, Unique cols=%d, Hash compute: %d (was %d entries)\n",
		len(rowSet), len(colSet), len(rowSet)+len(colSet), len(expanded.Entries))

	// 构建 ExpandedHashMapping
	expHashMapping := &ExpandedHashMapping{
		RowHashes:   make([]string, len(expanded.Entries)),
		ColHashes:   make([]string, len(expanded.Entries)),
		Flags:       expanded.Flags,
		NumMatrices: n,
	}
	for i, e := range expanded.Entries {
		rv := firstMat.Row[e.Slots[0]]
		cv := lastMat.Col[e.Slots[n-1]]
		expHashMapping.RowHashes[i] = rowHashCache[rv]
		expHashMapping.ColHashes[i] = colHashCache[cv]
	}

	// 释放 expanded 和缓存 / Release expanded and caches
	expanded = nil
	rowHashCache = nil
	colHashCache = nil
	rowSet = nil
	colSet = nil
	runtime.GC()
	debug.FreeOSMemory()
	fmt.Printf("  Hash mapping: %d entries built\n", len(expHashMapping.RowHashes))

	// 注意: matrices 暂不释放，保留用于 Step 10 诊断输出
	// reordered 在加密完成后释放

	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	fmt.Printf("  Go Alloc=%.1f MB after release\n", float64(memStats.Alloc)/(1024*1024))

	// ===== Step 8: 分批加密 + 密文乘法 =====
	fmt.Println("\n[Step 8] 分批加密 + 密文乘法，密文写入磁盘 ...")

	totalLen := len(reordered[0])
	totalBlocks := (totalLen + maxSlots - 1) / maxSlots
	if totalBlocks < 1 {
		totalBlocks = 1
	}
	fmt.Printf("  Total blocks: %d (slots=%d)\n", totalBlocks, maxSlots)

	ctFileList := make([]string, 0, totalBlocks)

	// 显示当前内存状态（系统实际 + Go runtime）/ Display memory status
	systemAvailMB := getSystemAvailableMB()
	var preMemStats runtime.MemStats
	runtime.ReadMemStats(&preMemStats)
	preHeapAllocMB := float64(preMemStats.HeapAlloc) / (1024 * 1024)
	preHeapSysMB := float64(preMemStats.Sys) / (1024 * 1024)
	fmt.Printf("  [Memory] System available=%.1fMB, Go heap=%.1fMB (arena=%.1fMB)\n",
		systemAvailMB, preHeapAllocMB, preHeapSysMB)

	// ===== 基于可用内存动态计算 chunkBlocks =====
	chunkBlocks := computeChunkBlocks(scheme, ckksEnv, bgvEnv, n, totalBlocks)

	totalEncTime := 0.0
	totalMulTime := 0.0
	totalCTCount := 0

	for blockStart := 0; blockStart < totalBlocks; blockStart += chunkBlocks {
		blockEnd := blockStart + chunkBlocks
		if blockEnd > totalBlocks {
			blockEnd = totalBlocks
		}
		valStart := blockStart * maxSlots
		valEnd := blockEnd * maxSlots
		if valEnd > totalLen {
			valEnd = totalLen
		}

		fmt.Printf("  [Chunk] blocks %d-%d/%d, vals %d-%d/%d\n",
			blockStart, blockEnd-1, totalBlocks, valStart, valEnd-1, totalLen)

		// Step 8a: 加密当前 chunk
		chunkValues := make([][]float64, n)
		for i := 0; i < n; i++ {
			chunkValues[i] = reordered[i][valStart:valEnd]
		}
		tEncStart := time.Now()

		var encryptedChunk []*EncryptedChunk
		switch scheme {
		case SchemeCKKS:
			encryptedChunk = EncryptReorderedChunkCKKS(ckksEnv, chunkValues)
		case SchemeBFV:
			encryptedChunk = EncryptReorderedChunkBGV(bgvEnv, chunkValues)
		}
		tEncChunk := time.Since(tEncStart).Seconds()
		totalEncTime += tEncChunk

		// Step 8b: 同态密文乘法 — 对 chunk 内各 chunk 的密文做链乘
		tMulStart := time.Now()
		var encryptedResult *EncryptedChunk
		switch scheme {
		case SchemeCKKS:
			encryptedResult = MultiplyEncryptedChunkCKKS(ckksEnv, encryptedChunk)
		case SchemeBFV:
			encryptedResult = MultiplyEncryptedChunkBGV(bgvEnv, encryptedChunk)
		}
		tMulChunk := time.Since(tMulStart).Seconds()
		totalMulTime += tMulChunk

		// Step 8c: 将密文打包写入归档文件（每 chunk 一个归档）
		// Pack ciphertexts into a single archive per chunk
		archiveFileName := fmt.Sprintf("chunk_%04d.bin", blockStart)
		archivePath := filepath.Join(ctArchiveDir, archiveFileName)
		if err := SaveCiphertextArchive(archivePath, encryptedResult.Ciphertexts); err != nil {
			panic(fmt.Errorf("save ct archive: %w", err))
		}
		ctFileList = append(ctFileList, archivePath)
		totalCTCount += len(encryptedResult.Ciphertexts)

		fmt.Printf("    encrypt=%.3fs, multiply=%.3fs, saved %d ciphertexts -> %s\n",
			tEncChunk, tMulChunk, len(encryptedResult.Ciphertexts), archiveFileName)

		for i := range encryptedChunk {
			encryptedChunk[i] = nil
		}
		encryptedChunk = nil
		encryptedResult = nil
		runtime.GC()
	}

	// 释放 reordered
	reordered = nil
	runtime.GC()
	debug.FreeOSMemory()

	fmt.Printf("\n  Total encrypt time: %.3fs, Total multiply time: %.3fs\n", totalEncTime, totalMulTime)
	fmt.Printf("  Total ciphertexts: %d (packed into %d archive files in %s/)\n",
		totalCTCount, len(ctFileList), ctArchiveDir)

	// ===== Step 9: 从磁盘读取密文归档 → 解密 → 流式写入磁盘 =====
	fmt.Println("\n[Step 9] 从磁盘读取密文归档 → 解密 → 流式写入磁盘 ...")

	// 串行解密所有归档，流式写入磁盘（每解密一个密文立即存盘）
	// Stream decryption: write each decrypted vector immediately to disk
	fmt.Printf("  [Decrypt] archives 0-%d/%d\n", len(ctFileList)-1, len(ctFileList))

	decryptedPath := filepath.Join(outputDir, "decrypted_values.bin")
	// 清空旧文件 / Clean old file
	os.Remove(decryptedPath)

	var paramsForLoad rlwe.ParameterProvider
	switch scheme {
	case SchemeCKKS:
		paramsForLoad = ckksEnv.Params
	case SchemeBFV:
		paramsForLoad = bgvEnv.Params
	}

	totalDecrypted := 0
	for idx := 0; idx < len(ctFileList); idx++ {
		cts, err := LoadCiphertextArchive(ctFileList[idx], paramsForLoad)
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
			// 截取到实际长度（仅最后一个密文可能需要截断）
			if totalDecrypted+len(values) > totalLen {
				values = values[:totalLen-totalDecrypted]
			}
			// 流式写入磁盘 / Stream write to disk
			if err := AppendFloat64SliceBinary(decryptedPath, values); err != nil {
				panic(fmt.Errorf("append decrypted: %w", err))
			}
			totalDecrypted += len(values)
			values = nil
			ct = nil
		}
		// 释放当前归档的密文切片
		cts = nil
	}

	fmt.Printf("  Decrypted values: %d entries (streamed to disk)\n", totalDecrypted)
	fmt.Printf("  Saved to: %s\n", decryptedPath)

	// 释放加密环境
	ckksEnv = nil
	bgvEnv = nil
	runtime.GC()
	debug.FreeOSMemory()

	// ===== Step 10: 哈希匹配对比解密结果与明文乘法结果 =====
	fmt.Println("\n[Step 10] 哈希匹配对比解密结果与明文乘法结果 ...")

	// 重新加载明文结果
	plainResult, err = LoadSparseMatrix(plainPath)
	if err != nil {
		panic(err)
	}
	fmt.Printf("  Plaintext result loaded: %dx%d, NNZ=%d\n",
		plainResult.Rows, plainResult.Cols, len(plainResult.Val))

	// 流式加载解密结果 / Load streamed decrypted results
	decryptedValues, err := LoadFloat64SliceBinary(decryptedPath)
	if err != nil {
		panic(fmt.Errorf("load decrypted: %w", err))
	}
	fmt.Printf("  Decrypted values loaded: %d entries\n", len(decryptedValues))

	fmt.Println("  Building reverse hash mapping ...")
	type hashPair struct {
		rowHash string
		colHash string
	}
	hashToEntries := make(map[hashPair][]int)
	for i := range expHashMapping.RowHashes {
		if i < len(decryptedValues) && math.Abs(decryptedValues[i]) < 1e-12 {
			continue
		}
		if !expHashMapping.Flags[i] {
			continue
		}
		key := hashPair{expHashMapping.RowHashes[i], expHashMapping.ColHashes[i]}
		hashToEntries[key] = append(hashToEntries[key], i)
	}
	fmt.Printf("  Unique hash pairs: %d (real entries only)\n", len(hashToEntries))

	// 对比
	var tolerance float64
	switch scheme {
	case SchemeCKKS:
		tolerance = 1e-3 // CKKS 浮点近似
	case SchemeBFV:
		tolerance = 0.5 // BFV 整数精确（允许浮点表示误差）
	}

	matchCount := 0
	mismatchCount := 0
	maxDiff := 0.0

	// 详细诊断输出（仅在 mismatch 时使用）
	type mismatchDetail struct {
		row, col     int
		plainVal     float64
		sumDec       float64
		diff         float64
		notFound     bool
		entryIndices []int
	}
	var mismatchDetails []mismatchDetail

	for i := range plainResult.Row {
		r := int(plainResult.Row[i])
		c := int(plainResult.Col[i])
		plainVal := plainResult.Val[i]

		rowHash := hks[0].HashIndex(r)
		colHash := hks[n].HashIndex(c)

		key := hashPair{rowHash, colHash}
		entryIndices, found := hashToEntries[key]
		if !found || len(entryIndices) == 0 {
			mismatchCount++
			mismatchDetails = append(mismatchDetails, mismatchDetail{
				row: r, col: c, plainVal: plainVal,
				notFound: true,
			})
			continue
		}

		sumDec := 0.0
		for _, idx := range entryIndices {
			if idx < len(decryptedValues) {
				sumDec += decryptedValues[idx]
			}
		}

		diff := math.Abs(plainVal - sumDec)
		if diff > maxDiff {
			maxDiff = diff
		}
		if diff <= tolerance {
			matchCount++
		} else {
			mismatchCount++
			mismatchDetails = append(mismatchDetails, mismatchDetail{
				row: r, col: c, plainVal: plainVal,
				sumDec: sumDec, diff: diff,
				entryIndices: entryIndices,
			})
		}
	}

	// 释放大的中间值
	expHashMapping = nil
	hashToEntries = nil
	runtime.GC()

	fmt.Printf("\n  Comparison Results:\n")
	fmt.Printf("    Scheme: %s\n", scheme)
	fmt.Printf("    Total non-zero entries in plaintext: %d\n", len(plainResult.Row))
	fmt.Printf("    Matched (within tolerance %.3f): %d\n", tolerance, matchCount)
	fmt.Printf("    Mismatched: %d\n", mismatchCount)
	fmt.Printf("    Max difference: %.6f\n", maxDiff)

	if mismatchCount > 0 {
		fmt.Println("\n  ====== DETAILED MISMATCH DIAGNOSTICS ======")
		maxShow := 20
		for mi, md := range mismatchDetails {
			if mi >= maxShow {
				fmt.Printf("  ... and %d more mismatches (showing first %d)\n",
					mismatchCount-maxShow, maxShow)
				break
			}
			fmt.Printf("\n  --- MISMATCH #%d: (%d,%d) plain=%.6f ---\n",
				mi+1, md.row, md.col, md.plainVal)

			if md.notFound {
				fmt.Println("    Status: NOT FOUND in hash mapping (no encrypted entries matched)")
				fmt.Println("    Possible causes:")
				fmt.Println("      - Hash collision: row/col hash doesn't match any expanded entry")
				fmt.Println("      - The plaintext entry has no corresponding encrypted path")
				// 尝试诊断哈希值
				fmt.Printf("    Row hash: %s, Col hash: %s\n",
					hks[0].HashIndex(md.row), hks[n].HashIndex(md.col))
			} else {
				fmt.Printf("    Decrypted sum: %.6f, Diff: %.6f\n", md.sumDec, md.diff)
				fmt.Printf("    Contributing encrypted entries: %d\n", len(md.entryIndices))

				for ei, eidx := range md.entryIndices {
					if eidx >= len(entrySlotsList) {
						continue
					}
					slots := entrySlotsList[eidx].slots

					// 获取该 entry 的解密值
					decVal := 0.0
					if eidx < len(decryptedValues) {
						decVal = decryptedValues[eidx]
					}

					// 显示原始矩阵中对应位置的非零值
					var origVals []string
					for mi2 := 0; mi2 < n; mi2++ {
						slotIdx := int(slots[mi2])
						if slotIdx >= 0 && slotIdx < len(matrices[mi2].Val) {
							mRow := matrices[mi2].Row[slotIdx]
							mCol := matrices[mi2].Col[slotIdx]
							mVal := matrices[mi2].Val[slotIdx]
							origVals = append(origVals, fmt.Sprintf(
								"[M%d:(%d,%d)=%.4f]", mi2, mRow, mCol, mVal))
						} else {
							origVals = append(origVals, fmt.Sprintf("[M%d:N/A]", mi2))
						}
					}

					fmt.Printf("      Entry[%d]: idx=%d, slots=%v, decrypted=%.6f\n",
						ei, eidx, slots, decVal)
					fmt.Printf("        Original: %s\n", strings.Join(origVals, " × "))
					// 计算原始乘积
					product := 1.0
					valid := true
					for mi2 := 0; mi2 < n; mi2++ {
						slotIdx := int(slots[mi2])
						if slotIdx >= 0 && slotIdx < len(matrices[mi2].Val) {
							product *= matrices[mi2].Val[slotIdx]
						} else {
							valid = false
							break
						}
					}
					if valid {
						fmt.Printf("        Original product: %.6f\n", product)
					}
				}

				// 计算原始乘积之和（明文计算结果）
				fmt.Printf("    Expected sum (from plaintext): %.6f\n", md.plainVal)
				fmt.Printf("    Actual sum (from decrypted):  %.6f\n", md.sumDec)
				fmt.Printf("    Difference: %.6f (tolerance: %.6f)\n", md.diff, tolerance)
			}
		}
		fmt.Println("  ====== END DIAGNOSTICS ======")
	}

	hks = nil
	matrices = nil
	entrySlotsList = nil
	decryptedValues = nil
	runtime.GC()

	// ===== 总结 =====
	fmt.Println("\n======================================================================")
	fmt.Println("  Matrix Chain Multiplication Complete")
	fmt.Println("======================================================================")
	fmt.Printf("  Scheme: %s\n", scheme)
	fmt.Printf("  Plaintext result: saved to %s\n", plainPath)
	fmt.Printf("  Decrypted values: saved to %s\n", decryptedPath)
	fmt.Printf("  Ciphertexts: %d packed into %d archives in %s/\n", totalCTCount, len(ctFileList), ctArchiveDir)
	fmt.Printf("  Verification: %d/%d matched (max diff=%.6f)\n", matchCount, len(plainResult.Row), maxDiff)
	if mismatchCount == 0 {
		fmt.Println("  ✓ All values match within tolerance!")
	} else {
		fmt.Printf("  ✗ %d values mismatched\n", mismatchCount)
	}
	fmt.Println("======================================================================")
}

////////////////////////////////////////////////////////////////////////////////
// 基于可用内存动态计算 chunkBlocks
////////////////////////////////////////////////////////////////////////////////

// getSystemAvailableMB 从 /proc/meminfo 读取系统实际可用内存 (MB)
// 读取 MemAvailable 字段，这是 Linux 内核估算的可回收/可用内存
// Get real system available memory from /proc/meminfo
func getSystemAvailableMB() float64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			var kb float64
			fmt.Sscanf(line, "MemAvailable: %f kB", &kb)
			return kb / 1024.0 // 转换为 MB
		}
	}
	return 0
}

// computeChunkBlocks 根据当前可用内存和密文估算大小，确定每个 chunk 可处理的 block 数量
// 算法：
//  1. 估算单个密文的内存占用（基于 RLWE 参数：N × L × 8 bytes × degree）
//  2. 读取 /proc/meminfo 获取系统实际可用内存，结合 Go runtime 堆使用
//  3. 每个 chunk 需要 numMatrices 个矩阵的密文
//  4. 用可用内存除以单 chunk 内存需求，得到 chunkBlocks
func computeChunkBlocks(
	scheme SchemeType,
	ckksEnv *ThresholdCKKS,
	bgvEnv *ThresholdBGV,
	numMatrices int,
	totalBlocks int,
) int {
	const (
		// 安全系数：实际运行中密文生成可能需要额外临时内存
		// 包括编码临时明文、加密中间态、评估器 buffer 等
		memorySafetyFactor = 3.0
		// 至少保留的系统内存（给 OS 其他进程）
		minSystemFreeMB = 512.0
	)

	// 获取对应方案的 RLWE 参数
	var rlweParams *rlwe.Parameters
	switch scheme {
	case SchemeCKKS:
		rlweParams = ckksEnv.Params.GetRLWEParameters()
	case SchemeBFV:
		rlweParams = bgvEnv.Params.GetRLWEParameters()
	}

	// 估算单个密文的内存占用
	// 密文 = (degree+1) 个多项式，每个多项式在 L 级 RNS 上
	// 每个系数为 uint64 (8 bytes)
	// 故：perCTBytes = (degree+1) × N × L × 8
	// 另加 ~20% 元数据开销（切片头、结构体字段等）
	N := rlweParams.N()
	L := rlweParams.RingQ().ModuliChainLength()
	degree := 1 // 标准 RLWE 密文为次数 1
	baseSize := float64(degree+1) * float64(N) * float64(L) * 8.0
	perCTBytes := int64(baseSize * 1.2) // 加 20% 元数据开销

	// 估算加密单个密文的临时内存（编码明文 + 加密中间态 ≈ 2 倍密文大小）
	perChunkCTMemory := int64(float64(perCTBytes) * (1 + memorySafetyFactor))

	// 获取系统实际可用内存（/proc/meminfo MemAvailable）
	systemAvailableMB := getSystemAvailableMB()

	// 获取 Go runtime 堆使用情况（仅用于日志诊断）
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	goHeapAllocMB := float64(memStats.HeapAlloc) / (1024 * 1024)
	goHeapSysMB := float64(memStats.Sys) / (1024 * 1024)

	// 计算有效的可用内存：系统可用 - 保留给 OS 的最低内存
	effectiveAvailableMB := systemAvailableMB - minSystemFreeMB
	if effectiveAvailableMB < 256.0 {
		effectiveAvailableMB = 256.0 // 保底 256MB
	}
	availableBytes := int64(effectiveAvailableMB * 1024 * 1024)

	// 计算每个 chunk 可容纳的密文数量
	// 每个 chunk 需要 numMatrices 个矩阵的密文
	ciphertextsPerChunk := int64(numMatrices)
	perChunkBytes := perChunkCTMemory * ciphertextsPerChunk

	if perChunkBytes <= 0 {
		perChunkBytes = int64(256 * 1024 * 1024)
	}

	// 计算最大 chunkBlocks
	maxChunkBlocks := int64(1)
	if perChunkBytes > 0 {
		maxChunkBlocks = availableBytes / perChunkBytes
	}

	if maxChunkBlocks < 1 {
		maxChunkBlocks = 1
	}

	// 不能超过 totalBlocks
	result := int(maxChunkBlocks)
	if result > totalBlocks {
		result = totalBlocks
	}

	// 打印诊断信息
	perCTMB := float64(perCTBytes) / (1024 * 1024)
	perChunkMB := float64(perChunkBytes) / (1024 * 1024)
	fmt.Printf("  Memory estimate: per-CT=%.1fMB, per-chunk=%.1fMB\n", perCTMB, perChunkMB)
	fmt.Printf("    System available=%.1fMB, Go heap=%.1fMB (arena=%.1fMB), effective=%.1fMB\n",
		systemAvailableMB, goHeapAllocMB, goHeapSysMB, effectiveAvailableMB)
	fmt.Printf("    chunkBlocks=%d\n", result)

	return result
}
