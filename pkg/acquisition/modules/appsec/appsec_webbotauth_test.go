package appsecacquisition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth/store"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

type oneShotLister struct{ dirs models.BotAuthDirectories }

func (l oneShotLister) List(context.Context, apiclient.BotAuthListOpts, string) (*apiclient.BotAuthList, *apiclient.Response, error) {
	return &apiclient.BotAuthList{Directories: l.dirs}, nil, nil
}

// The request as a bouncer forwards it: the client's request line in X-Crowdsec-Appsec-* headers.
func forwardedRequest(t *testing.T, uri string, h http.Header) *appsec.ParsedRequest {
	t.Helper()

	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:7422/", bytes.NewReader(nil))
	require.NoError(t, err)

	r.Header = h.Clone()
	r.Header.Set(appsec.IPHeaderName, "1.2.3.4")
	r.Header.Set(appsec.URIHeaderName, uri)
	r.Header.Set(appsec.VerbHeaderName, "GET")
	r.Header.Set(appsec.HostHeaderName, "shop.example")

	parsed, err := appsec.NewParsedRequestFromRequest(r, log.WithField("test", "wba"), appsec.BodySettings{})
	require.NoError(t, err)

	return &parsed
}

func TestRunnerVerifiesWebBotAuth(t *testing.T) {
	const dirURL = "https://chatgpt.com/.well-known/http-message-signatures-directory"

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	x := base64.RawURLEncoding.EncodeToString(pub)
	key, _, err := webbotauth.ParseJWK([]byte(`{"kty":"OKP","crv":"Ed25519","x":"` + x + `"}`))
	require.NoError(t, err)

	name, url, supported := "chatgpt", dirURL, true
	dirs := models.BotAuthDirectories{{
		Name: &name, URL: &url, Labels: []string{"ai-agent"},
		//nolint:usestdlibvars // a JWK crv, not a TLS curve
		Keys: []*models.BotAuthKey{{Jwk: map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x}, Thumbprint: &key.Thumbprint, Supported: &supported}},
	}}

	settings, err := (*webbotauth.Config)(nil).Settings()
	require.NoError(t, err)

	// What the client signed: its own host and path, not the bouncer's request to the WAF.
	signed := http.Header{"Signature-Agent": {`sig1="` + dirURL + `"`}}
	view := &webbotauth.RequestView{Method: "GET", Authority: "shop.example", RequestTarget: "/cart?x=1", Header: signed}
	input := fmt.Sprintf(`("@authority" "@path" "@query" "signature-agent";key="sig1");created=%d;expires=%d;keyid=%q;tag="web-bot-auth"`,
		time.Now().Unix(), time.Now().Unix()+60, key.Thumbprint)

	base, err := webbotauth.SignatureBase(view, input)
	require.NoError(t, err)

	signed.Set("Signature-Input", "sig1="+input)
	signed.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(priv, base))+":")

	newRunner := func(t *testing.T, filled bool) *AppsecRunner {
		s := store.New(log.WithField("test", "wba"))
		if filled {
			require.NoError(t, s.Refresh(t.Context(), oneShotLister{dirs: dirs}))
		}

		return &AppsecRunner{botAuth: webbotauth.NewVerifier(settings, s)}
	}

	tests := []struct {
		name       string
		filled     bool
		uri        string
		wantStatus string
	}{
		{name: "verified from the forwarded request line", filled: true, uri: "/cart?x=1", wantStatus: webbotauth.StatusValid},
		{name: "replayed on another path", filled: true, uri: "/admin?x=1", wantStatus: webbotauth.StatusInvalid},
		{name: "no bot registered: not verified at all", filled: false, uri: "/cart?x=1", wantStatus: webbotauth.StatusNone},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := forwardedRequest(t, tc.uri, signed)

			state := &appsec.AppsecRequestState{}
			newRunner(t, tc.filled).verifyWebBotAuth(state, req, log.WithField("test", "wba"))

			res := state.WebBotAuthResult()
			require.Equal(t, tc.wantStatus, res.Status, "reason %q", res.Reason)

			if tc.wantStatus == webbotauth.StatusValid {
				require.Equal(t, []string{"chatgpt"}, res.Names)
			}
		})
	}
}
