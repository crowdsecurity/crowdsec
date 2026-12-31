# sqlidetect

Classifies a string as SQL injection with a model trained on the sequence of SQL
token types the input lexes to. The model is a scikit-learn pipeline
(n-gram TF-IDF, L2 normalization, random forest) exported to a binary blob and
evaluated here in pure Go.

## Using it in crowdsec

Models live in `<data_dir>/models/` and are loaded only when a hub item lists
them as data with type `sqli-classifier`:

```yaml
data:
  - dest_file: models/sqli.bin
    type: sqli-classifier
```

The model name used below is relative to `models/`.

- expr helper: `ClassifierIsSQLI(input, "sqli.bin")`, returns a bool.
- AppSec rule, YAML: `match: {type: classifierSQL, value: sqli.bin}`.
- AppSec rule, SecLang: `@classifierDetectSQLi sqli.bin`.

A model that fails to load (bad file, rejected format) only logs an error; the
hub item still loads. After that, `ClassifierIsSQLI` logs an error and returns
false on every call naming that model, and an AppSec rule naming it fails to
load. Models are reloaded on a crowdsec reload.

## Encoding

The input is turned into a sequence of symbols. This is `encode-marked` in
`cmd/sqlprocessor` of `github.com/crowdsecurity/go-sqllexer` (v0.1.1), called
`marked-exec` in the POC. Training data must be encoded the same way.

1. Trim one trailing `\n`, then one trailing `\r`.
2. Split the input at every `'` and `"`. The quote characters are not lexed.
3. Lex each non-empty segment on its own, with
   `sqllexer.WithExecutableComments(true)`. Each token becomes its type name
   (`NUMBER`, `KEYWORD`, `SPACE`, ...; see `typeNames` in `encode.go`). `EOF` is
   not emitted.
4. Emit `QUOTE` between segments, one per quote character.

Why quotes are marked rather than lexed: payloads are full of unbalanced
quotes, and a dangling one makes the lexer swallow the rest of the input into a
single string token. Marking them keeps `x' OR 'a'='a` distinct from
`x OR a=a`.

Examples:

| Input | Symbols |
|---|---|
| `1 OR 1=1` | `NUMBER SPACE KEYWORD SPACE NUMBER OPERATOR NUMBER` |
| `' OR '1'='1` | `QUOTE SPACE KEYWORD SPACE QUOTE NUMBER QUOTE OPERATOR QUOTE NUMBER` |
| `O'Brien` | `IDENT QUOTE IDENT` |
| `admin'--` | `IDENT QUOTE COMMENT` |
| `1/*!50000union*/ select 1` | `NUMBER KEYWORD SPACE COMMAND SPACE NUMBER` |

The lexer version is part of the encoding: a lexer change that alters the
token output for some input changes what the model sees. Bumping
`go-sqllexer` needs the same care as changing the model.

## Scoring

1. Encode the input, stopping after `max_tokens` symbols if `max_tokens > 0`.
2. If there are fewer than `min_tokens` symbols, the input is not scored: score
   0, not an injection.
3. Build every 1- to 5-gram over the symbols. A symbol that is not in the
   model's alphabet breaks every n-gram that spans it.
4. Binary TF-IDF: each n-gram in the vocabulary sets its column to its IDF
   weight, once, however many times it occurs.
5. L2-normalize the vector.
6. Walk every tree and sum the leaf weights. The sum is the score; there is no
   post-transform, so the exporter must bake the forest averaging into the leaf
   weights.
7. Injection if `score >= threshold`.

## Blob format (version 4)

Little-endian throughout. `count` is a `u32`.

| Field | Type | Notes |
|---|---|---|
| magic | 4 bytes | `SQLI` |
| version | u32 | `4` |
| symbols | count, then per symbol `u16` length + bytes | Symbol names; the index is the symbol id. Fewer than 32. Must include `QUOTE`, and every other name must be a lexer token type name. |
| idf | count, then f32 each | One per feature column. |
| threshold | f32 | Operating point. NaN is rejected. |
| max_tokens | i32 | 0 for no cap. |
| min_tokens | i32 | 0 for no gate. |
| vocabulary | count, then per entry u32 key + i32 column | Maps an n-gram to a feature column. |
| nodes | count, then per node i32 right + i32 feature + f32 value | All trees, DFS preorder. |
| roots | count, then u32 each | Index of each tree's root node. |

N-gram key: `n << 25 | s0 << 20 | s1 << 15 | s2 << 10 | s3 << 5 | s4`, with
`s0..s(n-1)` the symbol ids and the unused low fields left 0.

Nodes: a leaf has `right == -1` and `value` is its weight. A branch goes to the
next node (its true-child) if `vals[feature] <= value`, else to `right`, which
must point after the branch.

The loader rejects bad magic or version, truncated blobs, trailing bytes, and
out-of-range references (features, columns, child and root nodes).

The blob does not record which encoding or lexer version it was trained with.
A model trained on an encoding without `QUOTE` is rejected; other mismatches
are not detected.

## Known gaps

These come from the encoding, so a retrain cannot fix them:

- `XOR` lexes as `IDENT`, so `1 XOR 1` looks like `1 foo 1`.
- `||` and `&&` lex as plain `OPERATOR`, like `=` or `+`.
- An unterminated `/*` lexes as `ERROR`.
