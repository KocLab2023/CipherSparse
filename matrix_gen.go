package main

import (
	"math/rand"
)

////////////////////////////////////////////////////////////////////////////////
// 矩阵随机生成 / Random Matrix Generation
////////////////////////////////////////////////////////////////////////////////

// GenerateSparseMatrix 生成随机稀疏矩阵
// 在 [valueMin, valueMax] 范围内均匀采样非零值
// Generate a random sparse matrix with uniform values in [valueMin, valueMax]
func GenerateSparseMatrix(rows, cols, nnz int, valueMin, valueMax float64, seed int64) *SparseMatrix {
	if nnz > rows*cols {
		panic("nnz exceeds matrix size")
	}
	rng := rand.New(rand.NewSource(seed))
	M := &SparseMatrix{
		Rows: rows,
		Cols: cols,
		Val:  make([]float64, 0, nnz),
		Row:  make([]int32, 0, nnz),
		Col:  make([]int32, 0, nnz),
	}
	used := make(map[int]struct{})
	for len(M.Val) < nnz {
		r := rng.Intn(rows)
		c := rng.Intn(cols)
		key := r*cols + c
		if _, exists := used[key]; exists {
			continue
		}
		used[key] = struct{}{}
		value := valueMin + rng.Float64()*(valueMax-valueMin)
		M.Row = append(M.Row, int32(r))
		M.Col = append(M.Col, int32(c))
		M.Val = append(M.Val, value)
	}
	return M
}

// GenerateDenseMatrix 生成稠密矩阵（所有位置均为非零元素）
// Generate a dense matrix (all positions are non-zero)
func GenerateDenseMatrix(rows, cols int, valueMin, valueMax float64, seed int64) *SparseMatrix {
	nnz := rows * cols
	rng := rand.New(rand.NewSource(seed))
	M := &SparseMatrix{
		Rows: rows,
		Cols: cols,
		Val:  make([]float64, 0, nnz),
		Row:  make([]int32, 0, nnz),
		Col:  make([]int32, 0, nnz),
	}
	for r := 0; r < rows; r++ {
		for c := 0; c < cols; c++ {
			value := valueMin + rng.Float64()*(valueMax-valueMin)
			M.Row = append(M.Row, int32(r))
			M.Col = append(M.Col, int32(c))
			M.Val = append(M.Val, value)
		}
	}
	return M
}

// GenerateMatricesWithFlags 根据维度和稠密标志生成矩阵序列
// scheme 决定值的类型和范围:
//
//	CKKS: float64, 范围 [1.0, 100.0]
//	BFV:  整数存入 float64, 范围 [1, 10] (确保乘积 < PlaintextModulus=65537)
//
// Generate a sequence of matrices with specified sparsity flags
func GenerateMatricesWithFlags(dims [][2]int, flags []int, nnzRatio float64, seed int64, scheme SchemeType) []*SparseMatrix {
	n := len(dims)
	matrices := make([]*SparseMatrix, n)

	// 根据方案选择值范围 / Select value range by scheme
	var valMin, valMax float64
	if scheme == SchemeBFV {
		// BFV 使用整数运算，值范围 [1, 10]，确保 3 矩阵链乘积 < 65537
		// BFV uses integer arithmetic, range [1, 10] for product < 65537
		valMin, valMax = 1.0, 10.0
	} else {
		// CKKS 浮点近似，范围 [1.0, 100.0]
		valMin, valMax = 1.0, 100.0
	}

	for i := 0; i < n; i++ {
		if flags[i] == 0 {
			d := dims[i][0]
			if dims[i][1] > d {
				d = dims[i][1]
			}
			nnz := int(nnzRatio * float64(d))
			if nnz < 1 {
				nnz = 1
			}
			if nnz > dims[i][0]*dims[i][1] {
				nnz = dims[i][0] * dims[i][1]
			}
			matrices[i] = GenerateSparseMatrix(dims[i][0], dims[i][1], nnz, valMin, valMax, seed+int64(i))
		} else {
			matrices[i] = GenerateDenseMatrix(dims[i][0], dims[i][1], valMin, valMax, seed+int64(i))
		}

		// BFV: 将值取整为整数
		// BFV: round values to integers
		if scheme == SchemeBFV {
			for j := range matrices[i].Val {
				matrices[i].Val[j] = float64(int64(matrices[i].Val[j] + 0.5))
			}
		}
	}
	return matrices
}
