// Package sqlidetecttest builds small model blobs for tests.
package sqlidetecttest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
)

// Node is a decision node, in DFS preorder: a branch's true-child is the next
// node, Right is its false-child. Right -1 marks a leaf whose weight is Val.
type Node struct {
	Right int32
	Feat  int32
	Val   float32
}

// Leaf returns a leaf adding w to the injection score.
func Leaf(w float32) Node { return Node{Right: -1, Val: w} }

// Spec describes a model.
type Spec struct {
	Symbols   []string
	IDF       []float32
	Threshold float32
	MaxTokens int32
	MinTokens int32
	// Vocab maps a space-separated n-gram of symbols to its feature column.
	Vocab map[string]int32
	Nodes []Node
	Roots []uint32
}

// Blob serializes s in the format sqlidetect.Load reads.
func (s Spec) Blob() []byte {
	var b bytes.Buffer

	w := func(v any) {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			panic(err)
		}
	}

	b.WriteString("SQLI")
	w(uint32(4))

	w(uint32(len(s.Symbols)))

	for _, sym := range s.Symbols {
		w(uint16(len(sym)))
		b.WriteString(sym)
	}

	w(uint32(len(s.IDF)))
	w(s.IDF)
	w(s.Threshold)
	w(s.MaxTokens)
	w(s.MinTokens)

	grams := make([]string, 0, len(s.Vocab))
	for g := range s.Vocab {
		grams = append(grams, g)
	}

	slices.Sort(grams)

	w(uint32(len(grams)))

	for _, g := range grams {
		w(s.key(g))
		w(s.Vocab[g])
	}

	w(uint32(len(s.Nodes)))

	for _, n := range s.Nodes {
		w(n.Right)
		w(n.Feat)
		w(n.Val)
	}

	w(uint32(len(s.Roots)))
	w(s.Roots)

	return b.Bytes()
}

// key packs an n-gram as len<<25 | s0<<20 | s1<<15 | ... with 5-bit symbol ids.
func (s Spec) key(gram string) uint32 {
	syms := strings.Fields(gram)
	key := uint32(len(syms)) << 25

	for j, sym := range syms {
		id := slices.Index(s.Symbols, sym)
		if id < 0 {
			panic(fmt.Sprintf("n-gram %q uses unknown symbol %q", gram, sym))
		}

		key |= uint32(id) << (20 - 5*j)
	}

	return key
}
