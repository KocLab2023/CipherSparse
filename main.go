package main

import (
	"fmt"
)

// main 测试入口：矩阵链乘法（支持 CKKS / BFV 双方案）
// Test entry point: matrix chain multiplication (CKKS / BFV dual-scheme)
func main() {
	// ============================================================
	// MatrixChainMult 测试入口 / Test Entry Point
	// ============================================================
	// 参数说明 / Parameters:
	//   dims:     矩阵维度列表（每个 [rows, cols]）/ Matrix dimension list
	//   flags:    稠密标志（0=稀疏, 1=稠密）/ Density flags (0=sparse, 1=dense)
	//   nnzRatio: 稀疏度系数（非零值 = nnzRatio × d, 仅对稀疏矩阵生效）
	//   scheme:   FHE 方案选择 / FHE scheme selector
	// ============================================================

	// 选择 FHE 方案 / Select FHE scheme
	scheme := SchemeCKKS // 可切换为 SchemeBFV
	// scheme := SchemeBFV // 可切换为 SchemeBFV

	fmt.Printf("FHE Scheme: %s\n", scheme)

	// --- 示例1: 稀疏×稀疏 (快速验证) ---
	// Example 1: sparse × sparse
	fmt.Println("===== 示例1: 稀疏矩阵 =====")
	d := 1 << 12
	dims1 := [][2]int{{d, d}, {d, d}}
	flags1 := []int{0, 0}
	nnzRatio1 := 10.0
	MatrixChainMult(dims1, flags1, nnzRatio1, scheme)

	// --- 示例2: 大稀疏矩阵 (d=2^10, nnzRatio=10) ---
	// Example 2: large sparse matrices
	// fmt.Println("\n===== 示例2: 大矩阵稀疏×稀疏×稀疏 =====")
	// d := 1 << 10
	// dims2 := [][2]int{{d, d}, {d, d}, {d, d}}
	// flags2 := []int{0, 0, 0}
	// nnzRatio2 := 10.0
	// MatrixChainMult(dims2, flags2, nnzRatio2, scheme)

	// --- 示例4: 稀疏矩阵×稠密向量 ---
	// Example 4: sparse matrix × dense vector
	// fmt.Println("\n===== 示例4: 稀疏矩阵×稠密向量 =====")
	// d := 1 << 12
	// dims4 := [][2]int{{d, d}, {d, 1}}
	// flags4 := []int{0, 1}
	// nnzRatio4 := 10.0
	// MatrixChainMult(dims4, flags4, nnzRatio4, scheme)
}
