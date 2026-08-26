package main

////////////////////////////////////////////////////////////////////////////////
// 明文稀疏矩阵乘法 / Plaintext Sparse Matrix Multiplication
////////////////////////////////////////////////////////////////////////////////

// cooKey COO 三元组索引键 (row, col)
// COO triplet index key (row, col)
type cooKey struct {
	r, c int32
}

// MultiplySparseMatrices 计算两个稀疏矩阵的乘积 C = A × B
// 时间复杂度: O(|A| * avg_nnz_per_row(B))，哈希聚合 O(1)
// 算法: 以 B 的行索引构建哈希表，对 A 的每个非零元素查找匹配
// Compute C = A × B for sparse matrices
// Time: O(|A| * avg_nnz_per_row(B)), hash-based aggregation O(1)
func MultiplySparseMatrices(A, B *SparseMatrix) *SparseMatrix {
	// 构建 B 的行索引哈希表 / Build row-index hash for B
	// key = B.Row[i], value = list of indices where B.Col matches
	colMap := make(map[int32][]int, len(B.Row))
	for i := range B.Row {
		colMap[B.Row[i]] = append(colMap[B.Row[i]], i)
	}

	// 哈希聚合: (row, col) -> accumulated value
	// Hash aggregation: (row, col) -> accumulated value
	agg := make(map[cooKey]float64)

	for i := range A.Row {
		aRow := A.Row[i]
		aCol := A.Col[i]
		aVal := A.Val[i]

		if bIndices, ok := colMap[aCol]; ok {
			for _, bIdx := range bIndices {
				k := cooKey{aRow, B.Col[bIdx]}
				agg[k] += aVal * B.Val[bIdx]
			}
		}
	}

	// 转换为 COO 三元组输出 / Convert to COO triplet output
	result := &SparseMatrix{
		Rows: A.Rows,
		Cols: B.Cols,
		Val:  make([]float64, 0, len(agg)),
		Row:  make([]int32, 0, len(agg)),
		Col:  make([]int32, 0, len(agg)),
	}
	for k, v := range agg {
		if v != 0 {
			result.Row = append(result.Row, k.r)
			result.Col = append(result.Col, k.c)
			result.Val = append(result.Val, v)
		}
	}
	return result
}

// MultiplySparseMatrixChain 计算多个稀疏矩阵的链乘 M1 × M2 × ... × Mn
// 时间复杂度: O(Σ|Mi| × avg_nnz_per_row(Mi+1))，每层哈希聚合 O(1)
// 算法: 迭代两两乘法 — 每层使用 MultiplySparseMatrices 进行哈希聚合
//
//	中间结果在每一层被聚合，大幅减少后续层的路径数
//
// 存储: COO 三元组格式 (Row, Col, Val)
// Compute chain product via iterative pairwise multiplication with hash aggregation
// Time: O(sum of |Mi| * avg_nnz_per_row(Mi+1)) with O(1) hash aggregation per level
func MultiplySparseMatrixChain(matrices []*SparseMatrix) *SparseMatrix {
	if len(matrices) == 0 {
		return nil
	}
	if len(matrices) == 1 {
		return matrices[0]
	}

	// 迭代两两乘法: result = M1 × M2 × ... × Mn
	// 每一层使用哈希聚合，收敛的路径被剪枝
	// Iterative pairwise multiply with hash-based aggregation at each level
	result := matrices[0]
	for i := 1; i < len(matrices); i++ {
		result = MultiplySparseMatrices(result, matrices[i])
	}
	return result
}
