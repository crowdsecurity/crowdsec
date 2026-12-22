package webbotauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func serveDirectory(t *testing.T, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()

	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)

	return srv, srv.URL + WellKnownPath
}

func TestFetch(t *testing.T) {
	chatgpt, err := os.ReadFile("testdata/chatgpt.json")
	require.NoError(t, err)

	chatgptKeys, _, err := ParseJWKS(chatgpt)
	require.NoError(t, err)

	n := len(chatgptKeys)

	big := bytes.Repeat([]byte(" "), MaxDirectorySize+1)

	pqKey := `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA"}]}`

	tests := []struct {
		name      string
		etag      string
		handler   http.HandlerFunc
		wantErr   string
		wantKeys  int
		wantAge   time.Duration
		wantNotMd bool
		wantWarn  string
	}{
		{
			name: "chatgpt, no-store clamped to 5 min",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", DirectoryMediaType)
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write(chatgpt)
			},
			wantKeys: n, wantAge: MinRefresh,
		},
		{
			name: "max-age honored",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", DirectoryMediaType+"; charset=utf-8")
				w.Header().Set("Cache-Control", "public, max-age=3600")
				_, _ = w.Write(chatgpt)
			},
			wantKeys: n, wantAge: time.Hour,
		},
		{
			name: "max-age clamped to 24 h",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", DirectoryMediaType)
				w.Header().Set("Cache-Control", "max-age=31536000")
				_, _ = w.Write(chatgpt)
			},
			wantKeys: n, wantAge: MaxRefresh,
		},
		{
			name: "not modified",
			etag: `"v1"`,
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("If-None-Match") == `"v1"` {
					w.WriteHeader(http.StatusNotModified)
					return
				}

				w.Header().Set("Content-Type", DirectoryMediaType)
				_, _ = w.Write(chatgpt)
			},
			wantNotMd: true, wantAge: DefaultRefresh,
		},
		{
			name: "redirect not followed",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "https://www.example.test/.well-known/http-message-signatures-directory")
				w.WriteHeader(http.StatusMovedPermanently)
			},
			wantErr: `redirecting to "https://www.example.test/.well-known/http-message-signatures-directory"`,
		},
		{
			name: "plain JSON refused",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(chatgpt)
			},
			wantErr: "media type",
		},
		{
			name:    "not found",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
			wantErr: "answered 404",
		},
		{
			name: "too large",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", DirectoryMediaType)
				_, _ = w.Write(big)
			},
			wantErr: "larger than",
		},
		{
			name: "unknown key type skipped, not fatal",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", DirectoryMediaType)
				_, _ = w.Write([]byte(pqKey))
			},
			wantKeys: 0, wantAge: DefaultRefresh, wantWarn: `kty "AKP": go-jose/go-jose: unsupported key type`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, u := serveDirectory(t, tc.handler)

			dir, err := Fetch(t.Context(), srv.Client(), u, tc.etag, time.Now())
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			require.Len(t, dir.Keys, tc.wantKeys)
			require.Equal(t, tc.wantAge, dir.MaxAge)
			require.Equal(t, tc.wantNotMd, dir.NotModified)

			if tc.wantWarn != "" {
				require.Contains(t, fmt.Sprint(dir.Warnings), tc.wantWarn)
			}
		})
	}

	t.Run("http refused", func(t *testing.T) {
		_, err := Fetch(t.Context(), http.DefaultClient, "http://example.test/keys", "", time.Now())
		require.ErrorContains(t, err, "https")
	})
}

func TestFetchDirectoryProof(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	jwk := jwkOf(t, pub)
	key, _, err := ParseJWK(mustJSON(t, jwk))
	require.NoError(t, err)

	body := mustJSON(t, map[string]any{"keys": []any{jwk}})
	sum := sha256.Sum256(body)
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"

	now := time.Now()
	fullProof := `("@authority";req "content-digest")`
	paramsTail := fmt.Sprintf(`;created=%d;keyid=%q;tag="http-message-signatures-directory"`, now.Unix(), key.Thumbprint)

	tests := []struct {
		name       string
		covered    string
		tamper     bool
		badInput   string
		wantSigned bool
		wantWarn   string
	}{
		{name: "valid proof", covered: fullProof, wantSigned: true},
		{name: "authority without req", covered: `("@authority" "content-digest")`, wantWarn: "does not cover"},
		{name: "no content-digest", covered: `("@authority";req)`, wantWarn: "does not cover"},
		{name: "forged signature", covered: fullProof, tamper: true, wantWarn: "not used as proof"},
		{name: "malformed Signature-Input", covered: fullProof, badInput: "sig1=(", wantWarn: "malformed Signature-Input"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, u := serveDirectory(t, func(w http.ResponseWriter, r *http.Request) {
				// RFC 9421 base of the full proof. The partial rows sign it too, so only their coverage is wrong.
				base := fmt.Sprintf("\"@authority\";req: %s\n\"content-digest\": %s\n\"@signature-params\": %s%s", r.Host, digest, fullProof, paramsTail)

				sig := ed25519.Sign(priv, []byte(base))
				if tc.tamper {
					sig[0] ^= 0xff
				}

				w.Header().Set("Content-Type", DirectoryMediaType)
				w.Header().Set("Content-Digest", digest)
				w.Header().Set("Signature-Input", "sig1="+tc.covered+paramsTail)
				w.Header().Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")

				if tc.badInput != "" {
					w.Header().Set("Signature-Input", tc.badInput)
				}
				_, _ = w.Write(body)
			})

			dir, err := Fetch(t.Context(), srv.Client(), u, "", now)
			require.NoError(t, err, "a bad proof never fails the fetch")
			require.Len(t, dir.Keys, 1)
			require.Equal(t, tc.wantSigned, dir.Signed[key.Thumbprint])

			if tc.wantWarn != "" {
				require.Contains(t, fmt.Sprint(dir.Warnings), tc.wantWarn)
			}
		})
	}
}
