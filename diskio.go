package main

import (
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

////////////////////////////////////////////////////////////////////////////////
// 磁盘 I/O 辅助函数 / Disk I/O Helpers
////////////////////////////////////////////////////////////////////////////////

// SaveSparseMatrix 将 SparseMatrix 序列化写入文件（gob 编码）
// Serialize SparseMatrix to file (gob encoding)
func SaveSparseMatrix(path string, mat *SparseMatrix) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	enc := gob.NewEncoder(f)
	if err := enc.Encode(mat); err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	return nil
}

// LoadSparseMatrix 从文件读取 SparseMatrix
// Deserialize SparseMatrix from file
func LoadSparseMatrix(path string) (*SparseMatrix, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	var mat SparseMatrix
	dec := gob.NewDecoder(f)
	if err := dec.Decode(&mat); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return &mat, nil
}

// SaveCiphertext 保存单个密文到文件（二进制序列化）
// Save a single ciphertext to file (binary serialization)
func SaveCiphertext(path string, ct *rlwe.Ciphertext) error {
	data, err := ct.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal ciphertext: %w", err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// LoadCiphertext 从文件加载密文（需提供参数以初始化结构体）
// Load a ciphertext from file (params required for initialization)
func LoadCiphertext(path string, params rlwe.ParameterProvider) (*rlwe.Ciphertext, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	ct := rlwe.NewCiphertext(params, 1)
	if err := ct.UnmarshalBinary(data); err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}
	return ct, nil
}

// SaveCiphertextArchive 将多个密文打包写入单个文件
// 格式: [numCIs uint32][len1 uint32][data1 bytes][len2 uint32][data2 bytes]...
// Pack multiple ciphertexts into a single archive file
func SaveCiphertextArchive(path string, cts []*rlwe.Ciphertext) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()

	// 写入密文数量 / Write count
	count := uint32(len(cts))
	if err := binary.Write(f, binary.LittleEndian, count); err != nil {
		return fmt.Errorf("write count: %w", err)
	}

	// 逐个写入密文: [length][data]
	for i, ct := range cts {
		data, err := ct.MarshalBinary()
		if err != nil {
			return fmt.Errorf("marshal ct[%d]: %w", i, err)
		}
		length := uint32(len(data))
		if err := binary.Write(f, binary.LittleEndian, length); err != nil {
			return fmt.Errorf("write length[%d]: %w", i, err)
		}
		if _, err := f.Write(data); err != nil {
			return fmt.Errorf("write data[%d]: %w", i, err)
		}
	}
	return nil
}

// LoadCiphertextArchive 从单个归档文件加载多个密文
// Load multiple ciphertexts from a single archive file
func LoadCiphertextArchive(path string, params rlwe.ParameterProvider) ([]*rlwe.Ciphertext, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	var count uint32
	if err := binary.Read(f, binary.LittleEndian, &count); err != nil {
		return nil, fmt.Errorf("read count: %w", err)
	}

	cts := make([]*rlwe.Ciphertext, count)
	for i := uint32(0); i < count; i++ {
		var length uint32
		if err := binary.Read(f, binary.LittleEndian, &length); err != nil {
			return nil, fmt.Errorf("read length[%d]: %w", i, err)
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(f, data); err != nil {
			return nil, fmt.Errorf("read data[%d]: %w", i, err)
		}
		ct := rlwe.NewCiphertext(params, 1)
		if err := ct.UnmarshalBinary(data); err != nil {
			return nil, fmt.Errorf("unmarshal ct[%d]: %w", i, err)
		}
		cts[i] = ct
	}
	return cts, nil
}

// SaveFloat64Slice 保存 float64 切片到文件（gob 编码）
// Save a float64 slice to file (gob encoding)
func SaveFloat64Slice(path string, data []float64) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	enc := gob.NewEncoder(f)
	if err := enc.Encode(data); err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	return nil
}

// LoadFloat64Slice 从文件读取 float64 切片
// Load a float64 slice from file
func LoadFloat64Slice(path string) ([]float64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	var data []float64
	dec := gob.NewDecoder(f)
	if err := dec.Decode(&data); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return data, nil
}

// AppendFloat64SliceBinary 将 float64 切片以二进制形式追加写入文件
// 格式: [uint64 count (optional, written on close)][float64 raw bytes]...
// Append a float64 slice to file in raw binary format for streaming
func AppendFloat64SliceBinary(path string, data []float64) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	// 将 float64 转换为字节并追加
	buf := make([]byte, 8*len(data))
	for i, v := range data {
		binary.LittleEndian.PutUint64(buf[i*8:], math.Float64bits(v))
	}
	if _, err := f.Write(buf); err != nil {
		return fmt.Errorf("write data: %w", err)
	}
	return nil
}

// LoadFloat64SliceBinary 从二进制文件加载 float64 切片
// Load a float64 slice from binary file (raw format)
func LoadFloat64SliceBinary(path string) ([]float64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data)%8 != 0 {
		return nil, fmt.Errorf("invalid data length: %d not multiple of 8", len(data))
	}
	count := len(data) / 8
	result := make([]float64, count)
	for i := 0; i < count; i++ {
		result[i] = math.Float64frombits(binary.LittleEndian.Uint64(data[i*8:]))
	}
	return result, nil
}

// SaveExpandedHashMapping 保存扩展哈希映射到文件
// Save expanded hash mapping to file
func SaveExpandedHashMapping(path string, mapping *ExpandedHashMapping) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	enc := gob.NewEncoder(f)
	if err := enc.Encode(mapping); err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	return nil
}

// LoadExpandedHashMapping 从文件加载扩展哈希映射
// Load expanded hash mapping from file
func LoadExpandedHashMapping(path string) (*ExpandedHashMapping, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	var mapping ExpandedHashMapping
	dec := gob.NewDecoder(f)
	if err := dec.Decode(&mapping); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return &mapping, nil
}
