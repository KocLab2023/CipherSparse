package main

import (
	"crypto/rand"
	"math/big"
	"sort"
)

////////////////////////////////////////////////////////////////////////////////
// 矩阵重排序 / Matrix Reordering
////////////////////////////////////////////////////////////////////////////////

// ReorderMatrix 根据索引列表重排序稀疏矩阵
// 将矩阵的非零值按 indices 指定的顺序排列（dummy 位置填 0/-1）
// Reorder a sparse matrix according to an index list
func ReorderMatrix(M *SparseMatrix, indices []int) *ReorderedMatrix {
	n := len(indices)
	res := &ReorderedMatrix{
		Values: make([]float64, n),
		Rows:   make([]int32, n),
		Cols:   make([]int32, n),
	}
	for i, idx := range indices {
		if idx == -1 {
			res.Values[i] = 0
			res.Rows[i] = -1
			res.Cols[i] = -1
			continue
		}
		res.Values[i] = M.Val[idx]
		res.Rows[i] = M.Row[idx]
		res.Cols[i] = M.Col[idx]
	}
	return res
}

////////////////////////////////////////////////////////////////////////////////
// 频率均衡 / Frequency Equalization
////////////////////////////////////////////////////////////////////////////////

// ComputeMaxFrequency 计算配对中每行/每列的最大频数
// Compute max frequency per row/column in pairs
func ComputeMaxFrequency(pairs []Pair, nnzA, nnzB int) (max1, max2 int, freqA, freqB []int) {
	freqA = make([]int, nnzA)
	freqB = make([]int, nnzB)
	for _, p := range pairs {
		freqA[p.AIndex]++
		freqB[p.BIndex]++
	}
	for _, v := range freqA {
		if v > max1 {
			max1 = v
		}
	}
	for _, v := range freqB {
		if v > max2 {
			max2 = v
		}
	}
	return
}

// BuildFlagVector 根据扩展配对构建标志向量
// 1=真实匹配, 0=dummy 填充
// Build flag vector from expanded pairs (1=real, 0=dummy)
func BuildFlagVector(pairs []ExpandedPair) []float64 {
	flag := make([]float64, len(pairs))
	for i, p := range pairs {
		if p.Flag {
			flag[i] = 1
		} else {
			flag[i] = 0
		}
	}
	return flag
}

// ExpandPairs 扩展配对以平衡各索引的频率
// 通过插入 dummy 配对使每行每列的频率达到最大值
// Expand pairs to balance frequencies by inserting dummy pairs
func ExpandPairs(pairs []Pair, nnzA, nnzB int) []ExpandedPair {
	max1, max2, freqA, freqB := ComputeMaxFrequency(pairs, nnzA, nnzB)

	result := make([]ExpandedPair, 0, len(pairs))

	// 原始配对 / Original pairs
	for _, p := range pairs {
		result = append(result, ExpandedPair{
			AIndex: p.AIndex, BIndex: p.BIndex, Flag: true,
		})
	}

	// 补齐 A 列 / Pad A columns
	for a := 0; a < nnzA; a++ {
		need := max1 - freqA[a]
		for need > 0 {
			found := false
			for b := 0; b < nnzB; b++ {
				if freqB[b] < max2 {
					result = append(result, ExpandedPair{
						AIndex: int32(a), BIndex: int32(b), Flag: false,
					})
					freqA[a]++
					freqB[b]++
					need--
					found = true
					break
				}
			}
			if !found {
				result = append(result, ExpandedPair{
					AIndex: int32(a), BIndex: -1, Flag: false,
				})
				freqA[a]++
				need--
			}
		}
	}

	// 补齐 B 列 / Pad B columns
	for b := 0; b < nnzB; b++ {
		need := max2 - freqB[b]
		for need > 0 {
			result = append(result, ExpandedPair{
				AIndex: -1, BIndex: int32(b), Flag: false,
			})
			freqB[b]++
			need--
		}
	}
	return result
}

// ShuffleExpandedPairs  Fisher-Yates 洗牌算法
// 随机打乱扩展配对的顺序
// Fisher-Yates shuffle for expanded pairs
func ShuffleExpandedPairs(pairs []ExpandedPair) {
	for i := len(pairs) - 1; i > 0; i-- {
		r, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			panic(err)
		}
		j := int(r.Int64())
		pairs[i], pairs[j] = pairs[j], pairs[i]
	}
}

////////////////////////////////////////////////////////////////////////////////
// 扩展匹配 / Expanded Matches
////////////////////////////////////////////////////////////////////////////////

// ExpandMatches 扩展匹配路径以实现频率均衡
// 为每条匹配路径的每一列添加 dummy 填充，使频率达到全局最大值
// 支持多矩阵（>2）的频率均衡
// Expand match paths for frequency equalization (multi-matrix support)
func ExpandMatches(matches []MatchPath, nnzPerMatrix []int) *ExpandedData {
	if len(matches) == 0 {
		return nil
	}

	numCols := len(matches[0].Slots)

	// 统计各列频率 / Count frequencies per column
	freq := make([][]int, numCols)
	globalMax := 0
	for col := 0; col < numCols; col++ {
		freq[col] = make([]int, nnzPerMatrix[col])
	}
	for _, m := range matches {
		for col, slot := range m.Slots {
			freq[col][int(slot)]++
			if freq[col][int(slot)] > globalMax {
				globalMax = freq[col][int(slot)]
			}
		}
	}

	// 构建线段树 / Build segment trees
	trees := make([]*minFreqSegTree, numCols)
	for col := 0; col < numCols; col++ {
		trees[col] = newMinFreqSegTree(freq[col])
	}

	// 预计算结果大小 / Precompute result size
	maxDummies := 0
	for col := 0; col < numCols; col++ {
		totalGap := 0
		for slot := 0; slot < nnzPerMatrix[col]; slot++ {
			totalGap += globalMax - freq[col][slot]
		}
		if totalGap > maxDummies {
			maxDummies = totalGap
		}
	}

	result := &ExpandedData{
		Entries: make([]ExpandedMatch, 0, len(matches)+maxDummies),
		Flags:   make([]bool, 0, len(matches)+maxDummies),
	}

	// 添加原始匹配 / Add original matches
	for _, m := range matches {
		slots := make([]int32, numCols)
		copy(slots, m.Slots)
		result.Entries = append(result.Entries, ExpandedMatch{Slots: slots})
		result.Flags = append(result.Flags, true)
	}

	// 补齐 dummy / Pad with dummies
	for col := 0; col < numCols; col++ {
		for slot := 0; slot < nnzPerMatrix[col]; slot++ {
			for trees[col].freq[slot] < globalMax {
				dummy := make([]int32, numCols)
				dummy[col] = int32(slot)
				trees[col].update(slot)

				for other := 0; other < numCols; other++ {
					if other == col {
						continue
					}
					minSlot := trees[other].queryMin()
					dummy[other] = int32(minSlot)
					trees[other].update(minSlot)
				}

				result.Entries = append(result.Entries, ExpandedMatch{Slots: dummy})
				result.Flags = append(result.Flags, false)
			}
		}
	}

	return result
}

////////////////////////////////////////////////////////////////////////////////
// 重排序矩阵值 / Reorder Matrix Values
////////////////////////////////////////////////////////////////////////////////

// ReorderMatrixByExpanded 根据 expanded 数据重排序单个矩阵
// Reorder a single matrix according to expanded data
func ReorderMatrixByExpanded(mat *SparseMatrix, expanded *ExpandedData, matrixIdx int) []float64 {
	if expanded == nil || len(expanded.Entries) == 0 {
		return nil
	}
	n := len(expanded.Entries)
	result := make([]float64, n)
	for i, e := range expanded.Entries {
		slot := e.Slots[matrixIdx]
		result[i] = mat.Val[int(slot)]
	}
	return result
}

// ReorderMatricesByExpanded 重排序所有矩阵（串行）
// Reorder all matrices (serial)
func ReorderMatricesByExpanded(matrices []*SparseMatrix, expanded *ExpandedData) [][]float64 {
	n := len(matrices)
	result := make([][]float64, n)
	for i := 0; i < n; i++ {
		result[i] = ReorderMatrixByExpanded(matrices[i], expanded, i)
	}
	return result
}

////////////////////////////////////////////////////////////////////////////////
// BuildExpandedPro 按 (首矩阵行索引, 末矩阵列索引) pair 的出现频率分层
//
// 算法:
//  1. 遍历 expanded 的所有 real entries，按 (row_idx, col_idx) 分组
//  2. 每组按 expanded 原始顺序排列 entry 索引，得到 freq(pair) 个 entry
//  3. Layer k (k=1..max_freq): 从每组取第 k 个 entry（freq≥k 才能取到）
//     - Layer 1: 所有 pair 的第 1 次出现（unique pair 数条）
//     - Layer 2: freq≥2 的 pair 的第 2 次出现
//     - ... 直到 Layer max_freq
//  4. 总层数 = max_freq（real entries 中 pair 的最大出现次数）
//  5. 所有层 entries 总数 = real entries 总数（不变）
////////////////////////////////////////////////////////////////////////////////
// BuildExpandedPro 按 pair 哈希索引分组 + 排序分层
// 用 pairHash{首矩阵行哈希, 末矩阵列哈希} 作为分组/排序键，而不是明文 row_idx, col_idx
// 这样加密后解密得到的 aggregated[pos] 的 pos 对应哈希排序位置，不暴露明文维度信息
// Sort and layer by pair hash indices (not plaintext row/col indices)
// group by pair hash {firstMat row hash, lastMat col hash} instead of plaintext row_idx, col_idx
func BuildExpandedPro(matrices []*SparseMatrix, expanded *ExpandedData, hks []*KeyedHash) *ExpandedPro {
	n := len(matrices)
	firstMat := matrices[0]
	lastMat := matrices[n-1]

	// Step 1: 按 pairHash 分组 real entries（跳过 dummy）
	// pairHash 是确定性的：同一 (row_idx, col_idx) → 同一 pairHash → 同一组
	type pairHash struct{ rh, ch string }
	pairToIndices := make(map[pairHash][]int)
	maxFreq := 0

	for i, e := range expanded.Entries {
		if !expanded.Flags[i] {
			continue // 跳过 dummy
		}
		rIdx := int(firstMat.Row[e.Slots[0]])
		cIdx := int(lastMat.Col[e.Slots[n-1]])
		pk := pairHash{rh: hks[0].HashIndex(rIdx), ch: hks[n].HashIndex(cIdx)}
		pairToIndices[pk] = append(pairToIndices[pk], i)
		freq := len(pairToIndices[pk])
		if freq > maxFreq {
			maxFreq = freq
		}
	}

	// Step 2: 按 pairHash 排序（freq DESC → rh ASC → ch ASC）
	pairKeys := make([]pairHash, 0, len(pairToIndices))
	for pk := range pairToIndices {
		pairKeys = append(pairKeys, pk)
	}
	sort.Slice(pairKeys, func(i, j int) bool {
		freqI := len(pairToIndices[pairKeys[i]])
		freqJ := len(pairToIndices[pairKeys[j]])
		if freqI != freqJ {
			return freqI > freqJ
		}
		if pairKeys[i].rh != pairKeys[j].rh {
			return pairKeys[i].rh < pairKeys[j].rh
		}
		return pairKeys[i].ch < pairKeys[j].ch
	})

	// Step 3: 构建各层 —— 自然分层，纯重排序，各层 entries 数 = 该层 freq 条件下的 real entry 数
	// Layer k: 从每组取第 k 个 entry（freq ≥ k 才取得到）
	// 把内部 pairKeys 转为外部 PairHash[] 存起来
	pairHashKeys := make([]PairHash, len(pairKeys))
	for i, pk := range pairKeys {
		pairHashKeys[i] = PairHash{RH: pk.rh, CH: pk.ch}
	}
	pro := &ExpandedPro{
		Layers:       make([]ExpandedProLayer, maxFreq),
		PairHashKeys: pairHashKeys,
		NumMatrices:  n,
		MaxFreq:      maxFreq,
	}

	for layerIdx := 0; layerIdx < maxFreq; layerIdx++ {
		layer := ExpandedProLayer{
			Entries: make([]ExpandedMatch, 0),
			PairIdx: make([]int, 0),
		}
		k := layerIdx + 1 // 第 k 次出现（1-indexed）
		for _, pk := range pairKeys {
			indices := pairToIndices[pk]
			if len(indices) >= k {
				origIdx := indices[k-1]
				layer.PairIdx = append(layer.PairIdx, origIdx)
				layer.Entries = append(layer.Entries, expanded.Entries[origIdx])
			}
		}
		pro.Layers[layerIdx] = layer
		pro.TotalReal += len(layer.Entries)
	}

	return pro
}
