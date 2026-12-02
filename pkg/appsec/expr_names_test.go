package appsec

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHookBuildUnknownNames(t *testing.T) {
	tests := []struct {
		name    string
		filter  string
		apply   string
		wantErr string
	}{
		{name: "unknown name in helper argument", apply: "DropRequest(Typo)", wantErr: "unknown name Typo"},
		{name: "misspelled constant", apply: "AllowProtocolError(ProtocolErrorMalformedUrl)", wantErr: "unknown name ProtocolErrorMalformedUrl"},
		{name: "unknown name in filter", filter: "Typo in ProtocolErrors", wantErr: "unknown name Typo"},
		{name: "env constant", apply: "AllowProtocolError(ProtocolErrorMalformedURI)"},
		{name: "env member", apply: "DropRequest(req.URL.Path)"},
		{name: "context-injected function", apply: `AddRequestScore(10, "x")`},
		{name: "let variable", apply: "let p = req.URL.Path; DropRequest(p)"},
		{name: "predicate pointer", filter: `any(ProtocolErrors, # == "x")`},
		{name: "builtin", filter: "len(ProtocolErrors) > 0"},
		{name: "$env", filter: "$env.IsInBand"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := Hook{Filter: tc.filter}
			if tc.apply != "" {
				h.Apply = []string{tc.apply}
			}

			err := h.Build(t.Context(), hookPreEval, nil)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
