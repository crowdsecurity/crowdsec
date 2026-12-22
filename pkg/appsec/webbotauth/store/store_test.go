package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

type fakeLister struct {
	res  *apiclient.BotAuthList
	err  error
	etag string
}

func (f *fakeLister) List(_ context.Context, opts apiclient.BotAuthListOpts, etag string) (*apiclient.BotAuthList, *apiclient.Response, error) {
	if !opts.UsableOnly {
		return nil, nil, errors.New("the WAF must only ask for usable keys")
	}

	f.etag = etag

	return f.res, nil, f.err
}

func testKey(t *testing.T, kid string) (*models.BotAuthKey, string) {
	t.Helper()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", //nolint:usestdlibvars // a JWK crv, not a TLS curve
		"x": base64.RawURLEncoding.EncodeToString(pub)}
	if kid != "" {
		jwk["kid"] = kid
	}

	raw, err := json.Marshal(jwk)
	require.NoError(t, err)

	key, _, err := webbotauth.ParseJWK(raw)
	require.NoError(t, err)

	return &models.BotAuthKey{Jwk: jwk, Thumbprint: new(key.Thumbprint), DirectorySigned: new(true), Supported: new(true)}, key.Thumbprint
}

func dir(name, url string, keys ...*models.BotAuthKey) *models.BotAuthDirectory {
	return &models.BotAuthDirectory{Name: new(name), URL: new(url), Labels: []string{"ai-agent"}, Keys: keys}
}

func TestStore(t *testing.T) {
	ctx := t.Context()
	s := New(log.WithField("test", "store"))
	require.True(t, s.Empty())

	k1, tp1 := testKey(t, "")
	k2, tp2 := testKey(t, "short")
	// A kid that equals another key's thumbprint must not shadow that key.
	k3, _ := testKey(t, tp1)

	l := &fakeLister{res: &apiclient.BotAuthList{ETag: `"v1"`, Directories: models.BotAuthDirectories{
		dir("chatgpt", "https://a.test/d", k1, k3),
		dir("google", "https://b.test/d", k2),
	}}}

	require.NoError(t, s.Refresh(ctx, l))
	require.False(t, s.Empty())

	m, ok := s.Lookup("https://a.test/d", tp1)
	require.True(t, ok)
	require.Equal(t, "chatgpt", m.Entry.Name)
	require.False(t, m.ViaKid)
	require.True(t, m.DirectorySigned)

	m, ok = s.Lookup("https://b.test/d", "short")
	require.True(t, ok, "kid alias")
	require.True(t, m.ViaKid)
	require.Equal(t, tp2, m.Key.Thumbprint)

	_, ok = s.Lookup("https://b.test/d", tp1)
	require.False(t, ok, "keys never cross directories")

	// Not modified: snapshot kept, ETag sent back.
	l.res = &apiclient.BotAuthList{NotModified: true}
	require.NoError(t, s.Refresh(ctx, l))
	require.Equal(t, `"v1"`, l.etag)

	_, ok = s.Lookup("https://a.test/d", tp1)
	require.True(t, ok)

	// LAPI down: snapshot kept.
	l.res, l.err = nil, errors.New("connection refused")
	require.Error(t, s.Refresh(ctx, l))

	_, ok = s.Lookup("https://a.test/d", tp1)
	require.True(t, ok)

	// An entry removed in LAPI disappears.
	l.res, l.err = &apiclient.BotAuthList{ETag: `"v2"`, Directories: models.BotAuthDirectories{dir("google", "https://b.test/d", k2)}}, nil
	require.NoError(t, s.Refresh(ctx, l))

	_, ok = s.Lookup("https://a.test/d", tp1)
	require.False(t, ok)
}

func TestRetryDelay(t *testing.T) {
	for failures, want := range map[int]time.Duration{
		0:   10 * time.Second,
		1:   20 * time.Second,
		2:   40 * time.Second,
		3:   pollInterval,
		100: pollInterval, // no shift overflow
	} {
		require.Equal(t, want, retryDelay(failures), "failures=%d", failures)
	}
}
