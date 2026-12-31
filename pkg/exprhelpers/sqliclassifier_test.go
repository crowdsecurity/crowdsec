package exprhelpers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/expr-lang/expr"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/sqlidetect/sqlidetecttest"
)

// keywordModel flags any input containing a SQL keyword.
func keywordModel(threshold float32) []byte {
	return sqlidetecttest.Spec{
		Symbols:   []string{"KEYWORD", "QUOTE"},
		IDF:       []float32{1},
		Threshold: threshold,
		Vocab:     map[string]int32{"KEYWORD": 0},
		Nodes:     []sqlidetecttest.Node{{Right: 2, Feat: 0, Val: 0}, sqlidetecttest.Leaf(0), sqlidetecttest.Leaf(1)},
		Roots:     []uint32{0},
	}.Blob()
}

func writeModel(t *testing.T, dataDir string, destFile string, blob []byte) {
	t.Helper()

	p := filepath.Join(dataDir, destFile)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, blob, 0o644))
}

func TestClassifierIsSQLI(t *testing.T) {
	require.NoError(t, Init(nil))

	dataDir := t.TempDir()
	writeModel(t, dataDir, "models/keyword.bin", keywordModel(0.5))
	// same input, but a threshold no score reaches: tells the models apart
	writeModel(t, dataDir, "models/sqli/never.bin", keywordModel(2))

	require.NoError(t, FileInit(dataDir, "models/keyword.bin", SQLIClassifierDataType))
	require.NoError(t, FileInit(dataDir, "models/sqli/never.bin", SQLIClassifierDataType))

	tests := []struct {
		name  string
		input string
		model string
		want  bool
	}{
		{"injection", "1 OR 1=1", "keyword.bin", true},
		{"benign", "hello world", "keyword.bin", false},
		{"model in a subfolder", "1 OR 1=1", "sqli/never.bin", false},
		{"model named with its folder", "1 OR 1=1", "models/keyword.bin", false},
		{"unknown model", "1 OR 1=1", "nope.bin", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]any{"input": tc.input, "model": tc.model}

			prog, err := expr.Compile("ClassifierIsSQLI(input, model)", GetExprOptions(env)...)
			require.NoError(t, err)

			got, err := expr.Run(prog, env)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestSQLIClassifierInit(t *testing.T) {
	dataDir := t.TempDir()
	writeModel(t, dataDir, "models/keyword.bin", keywordModel(0.5))
	writeModel(t, dataDir, "keyword.bin", keywordModel(0.5))
	writeModel(t, dataDir, "models/garbage.bin", []byte("not a model"))

	tests := []struct {
		name     string
		destFile string
		wantErr  string
	}{
		{"loads", "models/keyword.bin", ""},
		{"not under models", "keyword.bin", `"keyword.bin" must be in the models/ folder`},
		{"escapes models", "models/../keyword.bin", `"models/../keyword.bin" must be in the models/ folder`},
		{"missing file", "models/missing.bin", "no such file"},
		{"not a model", "models/garbage.bin", "loading models/garbage.bin: bad magic"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, Init(nil))

			err := FileInit(dataDir, tc.destFile, SQLIClassifierDataType)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)

			got, err := ClassifierIsSQLI("1 OR 1=1", "keyword.bin")
			require.NoError(t, err)
			require.Equal(t, true, got)
		})
	}
}

// A reload must pick up a model replaced on disk, e.g. by a hub upgrade.
func TestSQLIClassifierReload(t *testing.T) {
	require.NoError(t, Init(nil))

	dataDir := t.TempDir()
	writeModel(t, dataDir, "models/m.bin", keywordModel(0.5))
	require.NoError(t, FileInit(dataDir, "models/m.bin", SQLIClassifierDataType))

	got, _ := ClassifierIsSQLI("1 OR 1=1", "m.bin")
	require.Equal(t, true, got)

	writeModel(t, dataDir, "models/m.bin", keywordModel(2))

	// loading the same file twice without a reset keeps the first one
	require.NoError(t, FileInit(dataDir, "models/m.bin", SQLIClassifierDataType))

	got, _ = ClassifierIsSQLI("1 OR 1=1", "m.bin")
	require.Equal(t, true, got)

	ResetDataFiles()
	require.NoError(t, FileInit(dataDir, "models/m.bin", SQLIClassifierDataType))

	got, _ = ClassifierIsSQLI("1 OR 1=1", "m.bin")
	require.Equal(t, false, got)
}
