# CipherSparse — Sparse Matrix Chain Multiplication FHE System

A Fully Homomorphic Encryption (FHE) system for sparse matrix chain multiplication based on [Lattigo v6](https://github.com/tuneinsight/lattigo). Supports **Threshold CKKS** (floating-point approximation) and **Threshold BFV** (integer exact).

The core idea: every pair `(firstMat row_idx, lastMat col_idx)` in sparse matrix chain multiplication may be reached through **multiple middle paths**. We exploit this by:

1. **Sorting real multiplication paths by pair hash** and layering by occurrence frequency
2. Encrypting + chain-multiplying each layer independently so that paths for the same pair occupy the **same slot position across layers**
3. **Homomorphically adding same-chunk ciphertexts across layers** — one add per slot across layers = complete aggregation in the ciphertext domain
4. Decrypting **only Layer 1 size** ciphertexts (one per unique pair) instead of all layers

## Architecture at a Glance

### Multi-key Hashing (n+1 keys for n matrices)

```
hks[0]  → M1 row indices
hks[1]  → M1 col indices  =  M2 row indices    ← shared (only one key for the seam)
hks[2]  → M2 col indices  =  M3 row indices    ← shared
...
hks[n]  → Mn col indices
```

Each matrix boundary between `Mi.col` and `Mi+1.row` uses **one key** — no wasted keys, no extra leakage.

### PairHash-based Layering

Find all real chain-multiplication paths via hash-match → group by `PairHash{RH, CH}`:

```
RH = hks[0].HashIndex(M1.row_idx)   // first-matrix row hash
CH = hks[n].HashIndex(Mn.col_idx)   // last-matrix col hash
```

Deterministic sort: `freq DESC → RH ASC → CH ASC`.

Layer `k` takes the k-th occurrence of each `PairHash`. If a pair appears `freq` times, it contributes to Layer 1 through Layer `freq`. Layers naturally shrink — no dummy padding needed inside `expandedPro`.

### Cross-layer same-chunk encryption + homomorphic add

For each `chunkIdx` (0 → Layer1_blocks - 1):

```
Chunk 0:   Layer1 + Layer2 + ... + Layer8  → Encrypt + Mul → AddNew × AddNew → 1 CT
Chunk 1~12: Layer1 + Layer2 + Layer3     → Encrypt + Mul → AddNew × AddNew → 1 CT
Chunk 13+:  Layer1 alone                   → Encrypt + Mul →               1 CT
```

Result: exactly `Layer1_blocks` aggregated ciphertexts. Homomorphic add = O(blocks × slots) per chunk (very cheap compared to `MulRelinNew`).

Why slot alignment works: same `chunkIdx` + same `slotInChunk` → same `PairHash` → same pair in the original sparse matrix chain-multiply. So:

```
AddNew( Enc(Σ Ak×Bk×Ck) across layers ) = Enc( Σ_{all paths of pair p} Ak×Bk×Ck )
                                      = Enc( plaintext Result[row_p][col_p] )
```

## Features

- **Multi-key seam sharing**: n+1 HMAC-SHA256 keys, one per matrix boundary
- **PairHash determinism**: same pair always lands at the same slot position across layers
- **Homomorphic aggregation**: `AddNew` does the reduction — no plaintext-side sum, no plaintext index exposure inside ciphertexts
- **Minimal decryption**: decrypt Layer-1-size CTs only (not sum-of-all-layers)
- **Dummy isolation**: ExpandMatches dummy entries are **skipped** by BuildExpandedPro; zero leakage to ciphertexts
- **Dual FHE scheme**: Threshold CKKS (approx) and Threshold BFV (exact)
- **Ciphertext archive**: length-prefixed binary frame packing, fewer files

## Requirements

| Item | Requirement |
|------|-------------|
| Go | >= 1.24.0 |
| Dependency | github.com/tuneinsight/lattigo/v6 v6.2.0 |
| System Memory | >= 8GB |

## Install

```bash
git clone <this-repo> && cd CipherSparse
go mod download
go build .
go vet ./...
```

## Usage

Change parameters in `main.go` and run:

```bash
go run .
```

### Entry point

```go
func MatrixChainMult(dims [][2]int, flags []int, nnzRatio float64, scheme SchemeType)
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `dims` | `[][2]int` | Matrix dimensions, each `[rows, cols]` |
| `flags` | `[]int` | Density flags: `0` = sparse, `1` = dense |
| `nnzRatio` | `float64` | Non-zero count = `nnzRatio × max(rows, cols)` |
| `scheme` | `SchemeType` | `SchemeCKKS` or `SchemeBFV` |

### Example

```go
scheme := SchemeCKKS
d := 1 << 10
dims := [][2]int{{d, d}, {d, d}, {d, d}}
flags := []int{0, 0, 0}
nnzRatio := 10.0
MatrixChainMult(dims, flags, nnzRatio, scheme)
```

## Pipeline

```
Step 1:   Generate matrices → plaintext chain multiplication (COO hash aggregation, saved as plaintext_result.gob)
Step 2:   Init FHE environment (Threshold CKKS or Threshold BFV)
Step 3:   Build n+1 HMAC-SHA256 keys hks[0..n]; adjacent col/row share a key
Step 4:   FindAllChains — hash path matching for non-zero multiplication paths
Step 5:   ExpandMatches — pad dummy entries (frequency-balancing; dummy NOT used by expandedPro)
Step 5a:  BuildExpandedPro — group by PairHash{RH, CH}, sort (freq DESC → RH ASC → CH ASC), layer
          Returns expandedPro.Layers[0..maxFreq-1] + expandedPro.PairHashKeys[]
Step 6:   Layered reorder — look up matrices[mi].Val[Slots[mi]] per layer
Step 7:   PairHash → pos map — pairToAggPos[PairHash] = pos, directly from PairHashKeys index
Step 8:   Cross-chunk encrypt + chain-multiply + homomorphic add
          For each chunkIdx → for each layer with data at this chunk:
            EncryptReorderedChunk + MultiplyEncryptedChunk → AddCiphertextsChunk → save
Step 9:   Decrypt aggregated ciphertexts (Layer-1-sized blocks only) → aggregated[]
Step 10:  PairHash match comparison — plaintext Result map vs aggregated map → 100% match
```

## Project Structure

```
CipherSparse/
├── main.go                        # Entry point
├── CipherSparse.go                # Main orchestration — MatrixChainMult (Step 1–10)
├── types.go                       # PairHash, ExpandedPro, ExpandedProLayer
├── keyedhash.go                   # NewKeyedHashes(n+1), HashIndex → HMAC-SHA256
├── pairsoper.go                   # FindAllChains — hash-based path matching
├── segTree.go                     # Min-frequency segment tree (dummy balancing)
├── expandpairs.go                 # ExpandMatches + BuildExpandedPro (PairHash sort + layer)
├── matrix_gen.go                  # Sparse/dense matrix generation
├── plaintext_sparse_mult.go       # Plaintext sparse chain mult (verification)
├── ckks.go                        # CKKS: EncryptReorderedChunk / MultiplyEncryptedChunk / AddCiphertextsChunk
├── bgv.go                         # BFV: same three operations
└── diskio.go                      # Ciphertext archive read/write (length-prefixed frames)
```

## Output

Generated under `mcmat_output/`:

```
mcmat_output/
├── plaintext_result.gob           # Plaintext Result (GOB, for verification)
├── aggregated_values.bin          # Decrypted aggregated values (order = PairHashKeys sort order)
└── ciphertexts/aggregated/
    └── chunk_0000.bin ~ chunk_XXXX.bin   # Aggregated ciphertexts (Layer 1 blocks count)
```

## Verified Results (3 × 1024×1024 sparse matrices, nnzRatio=10)

```
Layer 1 (freq≥1): 394,266 entries → 49 blocks
Layer 2 (freq≥2): 102,365 entries
Layer 3 (freq≥3):  21,638 entries
Layer 4 (freq≥4):   4,047 entries
Layer 5 (freq≥5):     643 entries
Layer 6 (freq≥6):      82 entries
Layer 7 (freq≥7):      10 entries
Layer 8 (freq≥8):       1 entry

Aggregated ciphertexts: 49 blocks (Layer-1 size only)
Homomorphic add time:   ~0.006s  (negligible vs encrypt/chain-multiply)

Plaintext PairHash map:  394,266
Aggregated PairHash map: 394,266
Match:                   394,266 / 394,266 = 100%
Extra pair:              0
Max absolute diff:       0.0
```

## License

...
