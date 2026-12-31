// Package sqlidetect classifies input as SQL injection with a model trained on
// the sequence of SQL token types a lexer produces for it.
//
// A model is a scikit-learn pipeline (1..5-gram binary TF-IDF over the token
// type alphabet, L2 normalization, random forest) exported to a compact blob.
// The pipeline needs no tensor runtime, so it is reimplemented here.
package sqlidetect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
)

const (
	magic   = "SQLI"
	version = 4
	maxGram = 5
	// symbol ids are packed in 5-bit fields of the n-gram keys
	maxSymbols = 32
)

// node is one decision node. Nodes are stored in DFS preorder, so a branch's
// true-child is always the next node and needs no pointer.
type node struct {
	right int32   // false branch; -1 marks a leaf
	feat  int32   // feature column, unused for leaves
	val   float32 // threshold, or the leaf's class-1 weight
}

// Model scores input for SQL injection. It is safe for concurrent use.
type Model struct {
	symbolOf []int32 // model symbol id by lexer token type, -1 if absent
	quote    int32   // model symbol id of quoteSymbol

	idf   []float32
	vocab vocabTable
	nodes []node
	roots []uint32

	threshold float32
	maxTokens int
	minTokens int

	scratch sync.Pool
}

type scratch struct {
	ids     []int32
	vals    []float32
	touched []int32
}

// LoadFile reads a model blob from disk.
func LoadFile(path string) (*Model, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	return Load(b)
}

// Load parses a model blob.
func Load(b []byte) (*Model, error) {
	r := &reader{b: b}

	if got := r.bytesN(len(magic)); !bytes.Equal(got, []byte(magic)) {
		return nil, fmt.Errorf("bad magic %q, not a model blob", got)
	}

	if v := r.u32(); v != version {
		return nil, fmt.Errorf("unsupported model version %d, want %d", v, version)
	}

	nSyms := r.u32()
	if nSyms >= maxSymbols {
		return nil, fmt.Errorf("alphabet of %d symbols does not fit in 5 bits", nSyms)
	}

	m := &Model{symbolOf: make([]int32, len(typeNames)), quote: -1}
	for i := range m.symbolOf {
		m.symbolOf[i] = -1
	}

	for i := range nSyms {
		name := string(r.bytesN(int(r.u16())))
		if r.err != nil {
			break
		}

		if name == quoteSymbol {
			m.quote = int32(i)
			continue
		}

		t, ok := tokenTypeByName[name]
		if !ok {
			// the encoding never produces it: the model was trained on another one
			return nil, fmt.Errorf("model symbol %q is not produced by the encoding", name)
		}

		m.symbolOf[t] = int32(i)
	}

	if r.err == nil && m.quote < 0 {
		// trained on an encoding that drops quotes instead of marking them
		return nil, fmt.Errorf("model has no %s symbol", quoteSymbol)
	}

	nFeat := r.count(4)
	m.idf = make([]float32, nFeat)
	for i := range m.idf {
		m.idf[i] = r.f32()
	}

	m.threshold = r.f32()
	m.maxTokens = int(r.i32())
	m.minTokens = int(r.i32())

	nVocab := r.count(8)
	m.vocab = newVocabTable(nVocab)
	for range nVocab {
		key := r.u32()
		m.vocab.put(key, r.i32())
	}

	nNodes := r.count(12)
	m.nodes = make([]node, nNodes)
	for i := range m.nodes {
		m.nodes[i] = node{right: r.i32(), feat: r.i32(), val: r.f32()}
	}

	nTrees := r.count(4)
	m.roots = make([]uint32, nTrees)
	for i := range m.roots {
		m.roots[i] = r.u32()
	}

	if r.err != nil {
		return nil, fmt.Errorf("truncated model blob: %w", r.err)
	}

	if r.off != len(b) {
		return nil, fmt.Errorf("%d trailing bytes in model blob", len(b)-r.off)
	}

	if err := m.validate(); err != nil {
		return nil, err
	}

	m.scratch.New = func() any {
		return &scratch{vals: make([]float32, nFeat)}
	}

	return m, nil
}

func (m *Model) validate() error {
	if math.IsNaN(float64(m.threshold)) {
		return errors.New("model has no operating threshold")
	}

	if m.maxTokens < 0 || m.minTokens < 0 {
		return fmt.Errorf("negative token bounds (max %d, min %d)", m.maxTokens, m.minTokens)
	}

	if len(m.roots) == 0 {
		return errors.New("model contains no trees")
	}

	n := int32(len(m.nodes))
	nFeat := int32(len(m.idf))

	for i, nd := range m.nodes {
		if nd.right == -1 {
			continue
		}

		if int32(i)+1 >= n {
			return fmt.Errorf("branch node %d has no true-child", i)
		}

		if nd.right <= int32(i) || nd.right >= n {
			// a false-child at or before its parent would make the walk loop forever
			return fmt.Errorf("node %d false-branch %d out of range", i, nd.right)
		}

		if nd.feat < 0 || nd.feat >= nFeat {
			return fmt.Errorf("node %d references feature %d of %d", i, nd.feat, nFeat)
		}
	}

	for i, k := range m.vocab.keys {
		if k != 0 && (m.vocab.cols[i] < 0 || m.vocab.cols[i] >= nFeat) {
			return fmt.Errorf("vocabulary maps to feature %d of %d", m.vocab.cols[i], nFeat)
		}
	}

	for _, root := range m.roots {
		if root >= uint32(n) {
			return fmt.Errorf("tree root %d out of range", root)
		}
	}

	return nil
}

// Threshold is the operating point chosen at training time: a score at or
// above it is an injection.
func (m *Model) Threshold() float32 { return m.threshold }

// IsInjection reports whether input scores at or above the model's threshold.
func (m *Model) IsInjection(input string) bool {
	score, scored := m.evaluate(input)
	return scored && score >= m.threshold
}

// Score returns the probability that input is an injection. Input shorter than
// the model's minimum token count is not scored and gets 0.
func (m *Model) Score(input string) float32 {
	score, _ := m.evaluate(input)
	return score
}

func (m *Model) evaluate(input string) (float32, bool) {
	s := m.scratch.Get().(*scratch)
	defer m.release(s)

	s.ids = m.appendSymbols(s.ids, input)
	if len(s.ids) < m.minTokens {
		// too short to tell a payload from an ordinary value
		return 0, false
	}

	m.vectorize(s)

	return m.forest(s.vals), true
}

func (m *Model) release(s *scratch) {
	for _, i := range s.touched {
		s.vals[i] = 0
	}

	s.touched = s.touched[:0]
	s.ids = s.ids[:0]
	m.scratch.Put(s)
}

// vectorize turns s.ids into the L2-normalized binary TF-IDF vector in s.vals.
func (m *Model) vectorize(s *scratch) {
	var sumSq float64

	for n := 1; n <= maxGram; n++ {
		for i := 0; i+n <= len(s.ids); i++ {
			key := uint32(n) << 25
			ok := true

			for j := range n {
				id := s.ids[i+j]
				if id < 0 {
					// symbols outside the alphabet break every n-gram spanning them
					i += j
					ok = false

					break
				}

				key |= uint32(id) << (20 - 5*j)
			}

			if !ok {
				continue
			}

			col, hit := m.vocab.get(key)
			if !hit || s.vals[col] != 0 {
				// binary TF: a repeated n-gram counts once
				continue
			}

			v := m.idf[col]
			s.vals[col] = v
			s.touched = append(s.touched, col)
			sumSq += float64(v) * float64(v)
		}
	}

	if sumSq > 0 {
		inv := float32(1 / math.Sqrt(sumSq))
		for _, i := range s.touched {
			s.vals[i] *= inv
		}
	}
}

// forest sums the class-1 leaf weights of every tree.
func (m *Model) forest(vals []float32) float32 {
	var total float32

	for _, root := range m.roots {
		i := root

		for {
			nd := &m.nodes[i]
			if nd.right < 0 {
				total += nd.val
				break
			}

			if vals[nd.feat] <= nd.val {
				i++
			} else {
				i = uint32(nd.right)
			}
		}
	}

	return total
}

// reader is a little-endian cursor that latches the first failure.
type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) bytesN(n int) []byte {
	if r.err == nil && r.off+n > len(r.b) {
		r.err = io.ErrUnexpectedEOF
	}

	if r.err != nil {
		return make([]byte, n)
	}

	out := r.b[r.off : r.off+n]
	r.off += n

	return out
}

// count reads an element count and checks the blob can hold that many
// elements of size bytes, so a corrupt count cannot trigger a huge allocation.
func (r *reader) count(size int) uint32 {
	n := r.u32()
	if r.err == nil && uint64(n)*uint64(size) > uint64(len(r.b)-r.off) {
		r.err = io.ErrUnexpectedEOF
	}

	if r.err != nil {
		return 0
	}

	return n
}

func (r *reader) u16() uint16  { return binary.LittleEndian.Uint16(r.bytesN(2)) }
func (r *reader) u32() uint32  { return binary.LittleEndian.Uint32(r.bytesN(4)) }
func (r *reader) i32() int32   { return int32(r.u32()) }
func (r *reader) f32() float32 { return math.Float32frombits(r.u32()) }

// vocabTable is an open-addressed hash table from packed n-gram key to feature
// column, cheaper than a map for the tens of lookups each input does.
// Key 0 is the empty sentinel: every real key has its length in bits 25..27.
type vocabTable struct {
	keys  []uint32
	cols  []int32
	shift uint
}

func newVocabTable(n uint32) vocabTable {
	size, bits := uint32(8), uint(3)
	for size < n*2 {
		size *= 2
		bits++
	}

	return vocabTable{
		keys:  make([]uint32, size),
		cols:  make([]int32, size),
		shift: 32 - bits,
	}
}

// Fibonacci hashing keeps the high bits of the product: the low bits of the
// keys share structure (5-bit symbol fields).
const knuth = 2654435769

func (t *vocabTable) put(key uint32, col int32) {
	mask := uint32(len(t.keys) - 1)

	i := (key * knuth) >> t.shift
	for t.keys[i] != 0 && t.keys[i] != key {
		i = (i + 1) & mask
	}

	t.keys[i] = key
	t.cols[i] = col
}

func (t *vocabTable) get(key uint32) (int32, bool) {
	mask := uint32(len(t.keys) - 1)

	for i := (key * knuth) >> t.shift; ; i = (i + 1) & mask {
		switch t.keys[i] {
		case key:
			return t.cols[i], true
		case 0:
			return 0, false
		}
	}
}
