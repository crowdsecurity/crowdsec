package sqlidetect

import (
	"math"
	"strings"

	"github.com/crowdsecurity/go-sqllexer"
)

// typeNames are the symbol names models use, indexed by lexer token type.
// They match tokenTypeName in the lexer's cmd/sqlprocessor, which produced the
// training data.
var typeNames = [...]string{
	sqllexer.ERROR:                  "ERROR",
	sqllexer.EOF:                    "EOF",
	sqllexer.SPACE:                  "SPACE",
	sqllexer.STRING:                 "STRING",
	sqllexer.INCOMPLETE_STRING:      "INCOMPLETE_STRING",
	sqllexer.NUMBER:                 "NUMBER",
	sqllexer.IDENT:                  "IDENT",
	sqllexer.QUOTED_IDENT:           "QUOTED_IDENT",
	sqllexer.OPERATOR:               "OPERATOR",
	sqllexer.WILDCARD:               "WILDCARD",
	sqllexer.COMMENT:                "COMMENT",
	sqllexer.MULTILINE_COMMENT:      "MULTILINE_COMMENT",
	sqllexer.PUNCTUATION:            "PUNCTUATION",
	sqllexer.DOLLAR_QUOTED_FUNCTION: "DOLLAR_QUOTED_FUNCTION",
	sqllexer.DOLLAR_QUOTED_STRING:   "DOLLAR_QUOTED_STRING",
	sqllexer.POSITIONAL_PARAMETER:   "POSITIONAL_PARAMETER",
	sqllexer.BIND_PARAMETER:         "BIND_PARAMETER",
	sqllexer.FUNCTION:               "FUNCTION",
	sqllexer.SYSTEM_VARIABLE:        "SYSTEM_VARIABLE",
	sqllexer.UNKNOWN:                "UNKNOWN",
	sqllexer.COMMAND:                "COMMAND",
	sqllexer.KEYWORD:                "KEYWORD",
	sqllexer.JSON_OP:                "JSON_OP",
	sqllexer.BOOLEAN:                "BOOLEAN",
	sqllexer.NULL:                   "NULL",
	sqllexer.PROC_INDICATOR:         "PROC_INDICATOR",
	sqllexer.CTE_INDICATOR:          "CTE_INDICATOR",
	sqllexer.ALIAS_INDICATOR:        "ALIAS_INDICATOR",
}

var tokenTypeByName = func() map[string]sqllexer.TokenType {
	m := make(map[string]sqllexer.TokenType, len(typeNames))
	for t, name := range typeNames {
		m[name] = sqllexer.TokenType(t)
	}

	return m
}()

// quoteSymbol is the symbol the encoding emits where a quote stood. It is not
// a lexer token type.
const quoteSymbol = "QUOTE"

// appendSymbols encodes input as the training data was encoded (-mode
// encode-marked of the lexer's cmd/sqlprocessor) and appends the model symbol
// id of each token to dst, -1 for token types outside the model's alphabet.
//
// The input is split at each quote, each segment lexed separately, and QUOTE
// emitted in between. Quotes never reach the lexer: payloads are full of
// unbalanced ones, and a dangling quote would make it swallow the rest of the
// input into a single string token. Marking them instead of dropping them
// keeps "x' OR 'a'='a" apart from "x OR a=a".
//
// It stops at the model's token cap, which is equivalent to truncating the
// full sequence.
func (m *Model) appendSymbols(dst []int32, input string) []int32 {
	input = strings.TrimSuffix(input, "\n")
	input = strings.TrimSuffix(input, "\r")

	limit := math.MaxInt
	if m.maxTokens > 0 {
		limit = len(dst) + m.maxTokens
	}

	for len(dst) < limit {
		i := strings.IndexAny(input, `'"`)
		if i < 0 {
			return m.appendSegment(dst, input, limit)
		}

		dst = m.appendSegment(dst, input[:i], limit)
		if len(dst) >= limit {
			break
		}

		dst = append(dst, m.quote)
		input = input[i+1:]
	}

	return dst
}

func (m *Model) appendSegment(dst []int32, segment string, limit int) []int32 {
	if segment == "" {
		return dst
	}

	// explicit, so a change of the lexer's default cannot change the encoding
	lexer := sqllexer.New(segment, sqllexer.WithExecutableComments(true))

	for len(dst) < limit {
		tok := lexer.Scan()
		if tok == nil || tok.Type == sqllexer.EOF {
			break
		}

		id := int32(-1)
		if t := int(tok.Type); t >= 0 && t < len(m.symbolOf) {
			id = m.symbolOf[t]
		}

		dst = append(dst, id)
	}

	return dst
}
