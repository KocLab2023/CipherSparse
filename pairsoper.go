package main

////////////////////////////////////////////////////////////////////////////////
// 配对生成与链乘路径查找 / Pair Generation and Chain Path Finding
////////////////////////////////////////////////////////////////////////////////

// GeneratePairs 根据哈希值匹配两个矩阵的索引对
// Build Hash Table for B 然后扫描 A 查找匹配
// Generate matching index pairs from hashed matrix indices
func GeneratePairs(AHashes []string, BHashes []string) []Pair {
	pairs := make([]Pair, 0)

	// 构建 B 的哈希表 / Build hash table for B
	bucket := make(map[string][]int)
	for idx, hash := range BHashes {
		bucket[hash] = append(bucket[hash], idx)
	}

	// 扫描 A 查找匹配 / Scan A for matches
	for aIdx, hash := range AHashes {
		bList, exist := bucket[hash]
		if !exist {
			continue
		}
		for _, bIdx := range bList {
			pairs = append(pairs, Pair{
				AIndex: int32(aIdx),
				BIndex: int32(bIdx),
			})
		}
	}
	return pairs
}

// dfsChain 深度优先搜索所有矩阵乘法链路径
// DFS to find all chain paths across matrices
func dfsChain(
	matrices []HashedMatrixIndices,
	indices []map[string][]int,
	matrixIdx int,
	slot int,
	path []int32,
	results *[]MatchPath,
) {
	// 到达最后一个矩阵，保存路径 / Reached last matrix, save path
	if matrixIdx == len(matrices)-1 {
		finalPath := make([]int32, len(path))
		copy(finalPath, path)
		*results = append(*results, MatchPath{Slots: finalPath})
		return
	}

	current := matrices[matrixIdx]
	joinHash := current.ColHashes[slot]
	nextSlots := indices[matrixIdx+1][joinHash]

	for _, nextSlot := range nextSlots {
		newPath := append(path, int32(nextSlot))
		dfsChain(matrices, indices, matrixIdx+1, nextSlot, newPath, results)
	}
}

// FindAllChains 在所有矩阵间查找完整的乘法链路径
// 时间复杂度依赖匹配数量
// Find all complete matrix multiplication chain paths
func FindAllChains(matrices []HashedMatrixIndices) []MatchPath {
	if len(matrices) < 2 {
		return nil
	}

	// 为第 2~n 个矩阵建立 RowHash -> []slot 索引
	// Build RowHash -> []slot index for matrices 2..n
	indices := make([]map[string][]int, len(matrices))
	for i := 1; i < len(matrices); i++ {
		idx := make(map[string][]int)
		for slot, rowHash := range matrices[i].RowHashes {
			idx[rowHash] = append(idx[rowHash], slot)
		}
		indices[i] = idx
	}

	var results []MatchPath
	first := matrices[0]

	// 从第一个矩阵的每个非零元素开始 DFS / DFS from each nonzero in first matrix
	for slotA := range first.ColHashes {
		path := []int32{int32(slotA)}
		dfsChain(matrices, indices, 0, slotA, path, &results)
	}

	return results
}
