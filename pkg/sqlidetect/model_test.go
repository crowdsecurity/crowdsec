package sqlidetect_test

import (
	"encoding/binary"
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/sqlidetect"
	"github.com/crowdsecurity/crowdsec/pkg/sqlidetect/sqlidetecttest"
)

// tautology is small enough that expected scores can be worked out by hand:
//
//	col 0: "NUMBER OPERATOR NUMBER", idf 3 -> tree 0 adds 0.6 when present
//	col 1: "KEYWORD",                idf 4 -> tree 1 adds 0.3 when > 0.7
//	col 2: "COMMENT",                idf 5 -> no tree, only weighs in the L2 norm
//
// With cols 0 and 1 present the normalized vector is (0.6, 0.8), so 0.9 total.
// Adding col 2 brings col 1 down to 0.57. Alone, a feature normalizes to 1.0.
// IDENT is not in the alphabet.
func tautology() sqlidetecttest.Spec {
	return sqlidetecttest.Spec{
		Symbols:   []string{"NUMBER", "SPACE", "KEYWORD", "OPERATOR", "COMMENT", "QUOTE"},
		IDF:       []float32{3, 4, 5},
		Threshold: 0.85,
		Vocab:     map[string]int32{"NUMBER OPERATOR NUMBER": 0, "KEYWORD": 1, "COMMENT": 2},
		Nodes: []sqlidetecttest.Node{
			{Right: 2, Feat: 0, Val: 0},
			sqlidetecttest.Leaf(0),
			sqlidetecttest.Leaf(0.6),
			{Right: 5, Feat: 1, Val: 0.7},
			sqlidetecttest.Leaf(0),
			sqlidetecttest.Leaf(0.3),
		},
		Roots: []uint32{0, 3},
	}
}

func mustLoad(t *testing.T, spec sqlidetecttest.Spec) *sqlidetect.Model {
	t.Helper()

	m, err := sqlidetect.Load(spec.Blob())
	require.NoError(t, err)

	return m
}

func TestScore(t *testing.T) {
	gated := tautology()
	gated.MinTokens = 4

	capped := tautology()
	capped.MaxTokens = 3

	tests := []struct {
		name      string
		spec      sqlidetecttest.Spec
		input     string
		score     float32
		injection bool
	}{
		{"both features", tautology(), "1 OR 1=1", 0.9, true},
		{"repeated n-grams count once", tautology(), "1 OR 1=1 OR 2=2", 0.9, true},
		{"above argmax, below threshold", tautology(), "1=1", 0.6, false},
		{"keyword only", tautology(), "OR", 0.3, false},
		{"other features dilute the keyword", tautology(), "1 OR 1=1--", 0.6, false},
		{"benign", tautology(), "hello world", 0, false},
		{"symbol outside the alphabet breaks the n-gram", tautology(), "1=x=1", 0, false},
		{"a dangling quote does not swallow the rest", tautology(), "x' OR 1=1", 0.9, true},
		{"a quote breaks the n-gram", tautology(), "1'=1", 0, false},
		{"embedded NUL does not end the input", tautology(), "1\x00' OR 1=1", 0.9, true},
		{"trailing newline is ignored", tautology(), "1 OR 1=1\r\n", 0.9, true},
		{"empty", tautology(), "", 0, false},
		{"under min tokens is not scored", gated, "1=1", 0, false},
		{"at min tokens is scored", gated, "1 OR 1=1", 0.9, true},
		{"max tokens keeps the first tokens", capped, "1=1 OR 1", 0.6, false},
		{"max tokens drops the rest", capped, "1 OR 1=1", 0.3, false},
		{"max tokens counts quotes", capped, "'1=1", 0, false},
		{"max tokens stops at a quote", capped, "1=1'1=1", 0.6, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := mustLoad(t, tc.spec)
			require.InDelta(t, tc.score, m.Score(tc.input), 1e-6)
			require.Equal(t, tc.injection, m.IsInjection(tc.input))
		})
	}
}

// TestScoreReusesScratch scores inputs one after the other on the same model:
// features left over from a previous input would change the next score.
func TestScoreReusesScratch(t *testing.T) {
	m := mustLoad(t, tautology())

	for _, step := range []struct {
		input string
		score float32
	}{
		{"1 OR 1=1", 0.9},
		{"OR", 0.3},
		{"1=1", 0.6},
		{"hello", 0},
	} {
		require.InDelta(t, step.score, m.Score(step.input), 1e-6, step.input)
	}
}

func TestScoreConcurrent(t *testing.T) {
	m := mustLoad(t, tautology())
	inputs := map[string]float32{"1 OR 1=1": 0.9, "OR": 0.3, "1=1": 0.6, "hello": 0}

	var wg sync.WaitGroup

	for range 8 {
		wg.Go(func() {
			for range 200 {
				for in, want := range inputs {
					if got := m.Score(in); math.Abs(float64(got-want)) > 1e-6 {
						t.Errorf("Score(%q) = %v, want %v", in, got, want)
						return
					}
				}
			}
		})
	}

	wg.Wait()
}

func TestLoadRejects(t *testing.T) {
	valid := tautology().Blob()

	withSpec := func(f func(*sqlidetecttest.Spec)) []byte {
		s := tautology()
		f(&s)

		return s.Blob()
	}

	badVersion := append([]byte{}, valid...)
	binary.LittleEndian.PutUint32(badVersion[4:], 5)

	// the node count follows a fixed-size prefix; overwrite it with a huge value
	hugeCount := append([]byte{}, valid...)
	countOff := len(valid) - 4 - 2*4 - 6*12 - 4
	binary.LittleEndian.PutUint32(hugeCount[countOff:], math.MaxUint32)

	tests := []struct {
		name    string
		blob    []byte
		wantErr string
	}{
		{"empty", nil, "bad magic"},
		{"bad magic", []byte("NOPE\x04\x00\x00\x00"), "bad magic"},
		{"bad version", badVersion, "unsupported model version 5"},
		{"truncated", valid[:len(valid)-1], "truncated"},
		{"trailing bytes", append(append([]byte{}, valid...), 0), "trailing bytes"},
		{"huge count", hugeCount, "truncated"},
		{"symbol the encoding never produces", withSpec(func(s *sqlidetecttest.Spec) { s.Symbols = append(s.Symbols, "FOO") }), `"FOO" is not produced by the encoding`},
		{"no QUOTE symbol", withSpec(func(s *sqlidetecttest.Spec) { s.Symbols = s.Symbols[:5] }), "no QUOTE symbol"},
		{"too many symbols", withSpec(func(s *sqlidetecttest.Spec) { s.Symbols = append(s.Symbols, make([]string, 32-len(s.Symbols))...) }), "does not fit"},
		{"no threshold", withSpec(func(s *sqlidetecttest.Spec) { s.Threshold = float32(math.NaN()) }), "no operating threshold"},
		{"negative min tokens", withSpec(func(s *sqlidetecttest.Spec) { s.MinTokens = -1 }), "negative token bounds"},
		{"no trees", withSpec(func(s *sqlidetecttest.Spec) { s.Roots = nil }), "no trees"},
		{"root out of range", withSpec(func(s *sqlidetecttest.Spec) { s.Roots = []uint32{0, 6} }), "tree root 6 out of range"},
		{"branch without true-child", withSpec(func(s *sqlidetecttest.Spec) { s.Nodes[5] = sqlidetecttest.Node{Right: 4} }), "no true-child"},
		{"false-branch loops back", withSpec(func(s *sqlidetecttest.Spec) { s.Nodes[3].Right = 0 }), "false-branch 0 out of range"},
		{"false-branch past the end", withSpec(func(s *sqlidetecttest.Spec) { s.Nodes[3].Right = 6 }), "false-branch 6 out of range"},
		{"feature out of range", withSpec(func(s *sqlidetecttest.Spec) { s.Nodes[3].Feat = 3 }), "references feature 3 of 3"},
		{"vocabulary out of range", withSpec(func(s *sqlidetecttest.Spec) { s.Vocab["SPACE"] = 3 }), "vocabulary maps to feature 3 of 3"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sqlidetect.Load(tc.blob)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
