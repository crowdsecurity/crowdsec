package sqlidetect

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestEncoding pins the token sequences models see, as the lexer's
// cmd/sqlprocessor -mode encode-marked produces them. Models are trained on
// these: if a lexer upgrade changes one, deployed models silently score
// something else.
func TestEncoding(t *testing.T) {
	names := append(typeNames[:], quoteSymbol)

	identity := &Model{symbolOf: make([]int32, len(typeNames)), quote: int32(len(typeNames))}
	for i := range identity.symbolOf {
		identity.symbolOf[i] = int32(i)
	}

	tests := []struct {
		input string
		want  string
	}{
		{"1 OR 1=1", "NUMBER SPACE KEYWORD SPACE NUMBER OPERATOR NUMBER"},
		{"' OR '1'='1", "QUOTE SPACE KEYWORD SPACE QUOTE NUMBER QUOTE OPERATOR QUOTE NUMBER"},
		{`"x" OR ""=""`, "QUOTE IDENT QUOTE SPACE KEYWORD SPACE QUOTE QUOTE OPERATOR QUOTE QUOTE"}, //nolint:dupword // empty quoted strings
		{"O'Brien", "IDENT QUOTE IDENT"},
		{"12'34", "NUMBER QUOTE NUMBER"},
		{"'", "QUOTE"},
		{"admin'--", "IDENT QUOTE COMMENT"},
		{"1 OR 1=1#", "NUMBER SPACE KEYWORD SPACE NUMBER OPERATOR NUMBER COMMENT"},
		{"1\x00' OR 1=1--", "NUMBER UNKNOWN QUOTE SPACE KEYWORD SPACE NUMBER OPERATOR NUMBER COMMENT"},
		{"1/*!50000union*/ select 1", "NUMBER KEYWORD SPACE COMMAND SPACE NUMBER"},
		{"SELECT * FROM users", "COMMAND SPACE WILDCARD SPACE KEYWORD SPACE IDENT"},
		{"1; DROP TABLE users", "NUMBER PUNCTUATION SPACE COMMAND SPACE KEYWORD SPACE IDENT"},
		{"max-age=0", "IDENT OPERATOR IDENT OPERATOR NUMBER"},
		{"foo'\r\n", "IDENT QUOTE"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			var got []string
			for _, id := range identity.appendSymbols(nil, tc.input) {
				got = append(got, names[id])
			}

			require.Equal(t, tc.want, strings.Join(got, " "))

			// a token cap must be the same as truncating the full sequence
			for limit := 1; limit <= len(got); limit++ {
				capped := &Model{symbolOf: identity.symbolOf, quote: identity.quote, maxTokens: limit}
				require.Len(t, capped.appendSymbols(nil, tc.input), limit)
				require.Equal(t, identity.appendSymbols(nil, tc.input)[:limit], capped.appendSymbols(nil, tc.input), "max tokens %d", limit)
			}
		})
	}
}

func TestTypeNamesComplete(t *testing.T) {
	for i, name := range typeNames {
		require.NotEmpty(t, name, "no name for lexer token type %d", i)
	}
}
