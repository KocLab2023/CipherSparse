package main

// minFreqSegTree 最小频率线段树
// 用于高效查询最小频率对应的 slot（频率相同时取索引最小）
// 用于 frequency equalization 中的 dummy 填充选择
// Min-frequency segment tree for efficient slot lookup
// (returns smallest index among ties, used for dummy padding selection)
type minFreqSegTree struct {
	n    int   // 元素数量 / Element count
	freq []int // 各 slot 的当前频率（共享外部切片）/ Current frequency per slot (shared)
	minF []int // 线段树节点：子树最小频率 / Segment tree node: subtree min frequency
	minS []int // 线段树节点：最小频率对应的 slot / Segment tree node: slot with min frequency
}

// newMinFreqSegTree 构建线段树
// Build a segment tree from frequency data
func newMinFreqSegTree(freq []int) *minFreqSegTree {
	n := len(freq)
	t := &minFreqSegTree{
		n:    n,
		freq: freq,
		minF: make([]int, 4*n),
		minS: make([]int, 4*n),
	}
	if n > 0 {
		t.build(1, 0, n-1)
	}
	return t
}

// build 递归构建线段树节点
// Recursively build segment tree nodes
func (t *minFreqSegTree) build(node, l, r int) {
	if l == r {
		t.minF[node] = t.freq[l]
		t.minS[node] = l
		return
	}
	mid := (l + r) / 2
	t.build(node*2, l, mid)
	t.build(node*2+1, mid+1, r)
	t.pushUp(node)
}

// pushUp 向上合并子节点（<= 保证频率相同时取左子树）
// Merge child results (<= ensures left-first on tie)
func (t *minFreqSegTree) pushUp(node int) {
	left, right := node*2, node*2+1
	if t.minF[left] <= t.minF[right] {
		t.minF[node] = t.minF[left]
		t.minS[node] = t.minS[left]
	} else {
		t.minF[node] = t.minF[right]
		t.minS[node] = t.minS[right]
	}
}

// update 将 slot 的频率加 1 并更新线段树
// Increment slot frequency and update segment tree
func (t *minFreqSegTree) update(slot int) {
	t.freq[slot]++
	t.doUpdate(1, 0, t.n-1, slot)
}

// doUpdate 递归更新指定 slot 的路径
// Recursively update path for a given slot
func (t *minFreqSegTree) doUpdate(node, l, r, slot int) {
	if l == r {
		t.minF[node] = t.freq[l]
		return
	}
	mid := (l + r) / 2
	if slot <= mid {
		t.doUpdate(node*2, l, mid, slot)
	} else {
		t.doUpdate(node*2+1, mid+1, r, slot)
	}
	t.pushUp(node)
}

// queryMin 查询当前频率最小的 slot（频率相同时返回索引最小的）
// O(1) 直接返回根节点结果
// Query slot with minimum frequency (smallest index on tie)
// O(1) — returns root value directly
func (t *minFreqSegTree) queryMin() int {
	if t.n == 0 {
		return -1
	}
	return t.minS[1]
}
