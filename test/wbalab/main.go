// wbalab plays a Web Bot Auth bot for functional tests: it creates a bot key, serves
// the bot's key directory over HTTPS, and signs requests.
package main

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: wbalab init|serve|sign [flags]")
	}

	var err error

	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}

	if err != nil {
		log.Fatal(err)
	}
}

// cmdInit writes the bot's Ed25519 key. The directory server's certificate comes from
// the caller, as server.pem and server-key.pem in the same directory.
func cmdInit(argv []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", ".", "output directory")
	_ = fs.Parse(argv)

	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}

	_, botKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	botDER, _ := x509.MarshalPKCS8PrivateKey(botKey)

	return os.WriteFile(filepath.Join(*dir, "bot.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: botDER}), 0o600)
}

func loadBot(dir string) (ed25519.PrivateKey, *webbotauth.Key, error) {
	data, err := os.ReadFile(filepath.Join(dir, "bot.key"))
	if err != nil {
		return nil, nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, nil, fmt.Errorf("no PEM in %s", dir)
	}

	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}

	priv := k.(ed25519.PrivateKey)
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", //nolint:usestdlibvars // a JWK crv, not a TLS curve
		"x": base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))}

	raw, _ := json.Marshal(jwk)

	key, _, err := webbotauth.ParseJWK(raw)
	if err != nil {
		return nil, nil, err
	}

	return priv, key, nil
}

func cmdServe(argv []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("dir", ".", "directory written by init")
	addr := fs.String("addr", "127.0.0.1:0", "listen address")
	addrFile := fs.String("addr-file", "", "write the address actually listened on here, for a random port")
	_ = fs.Parse(argv)

	priv, key, err := loadBot(*dir)
	if err != nil {
		return err
	}

	body, _ := json.Marshal(map[string]any{"keys": []json.RawMessage{key.Raw}})
	sum := sha256.Sum256(body)
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"

	http.HandleFunc(webbotauth.WellKnownPath, func(w http.ResponseWriter, r *http.Request) {
		params := fmt.Sprintf(`("@authority";req "content-digest");created=%d;expires=%d;keyid=%q;tag="http-message-signatures-directory"`,
			time.Now().Unix(), time.Now().Unix()+300, key.Thumbprint)

		base := fmt.Sprintf("\"@authority\";req: %s\n\"content-digest\": %s\n\"@signature-params\": %s", r.Host, digest, params)

		w.Header().Set("Content-Type", webbotauth.DirectoryMediaType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Digest", digest)
		w.Header().Set("Signature-Input", "sig1="+params)
		w.Header().Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(base)))+":")
		_, _ = w.Write(body)
	})

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}

	if *addrFile != "" {
		if err := os.WriteFile(*addrFile, []byte(ln.Addr().String()), 0o644); err != nil {
			return err
		}
	}

	log.Printf("serving %s on %s, keyid %s", webbotauth.WellKnownPath, ln.Addr(), key.Thumbprint)

	return http.ServeTLS(ln, nil, filepath.Join(*dir, "server.pem"), filepath.Join(*dir, "server-key.pem"))
}

// cmdSign prints the headers a bot sends, one "Name: value" per line, for curl -H.
func cmdSign(argv []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	dir := fs.String("dir", ".", "directory written by init")
	agent := fs.String("agent", "", "Signature-Agent URL")
	method := fs.String("method", "GET", "request method")
	authority := fs.String("authority", "", "Host the request goes to")
	target := fs.String("target", "/", "path and query")
	label := fs.String("label", "sig1", "signature label")
	covered := fs.String("covered", `"@authority" "@method" "@path" "signature-agent";key="LABEL"`, "covered components, LABEL replaced")
	createdOffset := fs.Duration("created-offset", 0, "shift created, e.g. -48h for a stale signature")
	lifetime := fs.Duration("lifetime", 5*time.Minute, "expires - created")
	bodyFile := fs.String("body-file", "", "sign a Content-Digest of these bytes (as sent, so compressed if the request is)")
	_ = fs.Parse(argv)

	if *agent == "" || *authority == "" {
		return errors.New("-agent and -authority are required")
	}

	priv, key, err := loadBot(*dir)
	if err != nil {
		return err
	}

	createdSec := time.Now().Add(*createdOffset).Unix()
	cov := strings.ReplaceAll(*covered, "LABEL", *label)
	digest := ""

	if *bodyFile != "" {
		body, err := os.ReadFile(*bodyFile)
		if err != nil {
			return err
		}

		sum := sha256.Sum256(body)
		digest = "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
		cov += ` "content-digest"`
	}

	input := fmt.Sprintf(`(%s);created=%d;expires=%d;keyid=%q;tag="web-bot-auth"`, cov, createdSec, createdSec+int64(lifetime.Seconds()), key.Thumbprint)
	agentHeader := fmt.Sprintf("%s=%q", *label, *agent)

	// Built apart from the verifier's code, so a bug there cannot sign and verify the same wrong bytes.
	authorityNorm := strings.TrimSuffix(strings.ToLower(*authority), ":443")
	path, query, _ := strings.Cut(*target, "?")
	values := map[string]string{
		`"@authority"`:      authorityNorm,
		`"@method"`:         *method,
		`"@path"`:           cmp.Or(path, "/"),
		`"@query"`:          "?" + query,
		`"@target-uri"`:     "https://" + authorityNorm + *target,
		`"@request-target"`: *target,
		`"signature-agent"`: agentHeader,
		`"content-digest"`:  digest,
	}
	values[`"signature-agent";key="`+*label+`"`] = strconv.Quote(*agent)

	var base strings.Builder

	for c := range strings.FieldsSeq(cov) {
		v, ok := values[c]
		if !ok || v == "" {
			return fmt.Errorf("cannot sign component %s", c)
		}

		fmt.Fprintf(&base, "%s: %s\n", c, v)
	}

	base.WriteString(`"@signature-params": ` + input)

	if digest != "" {
		fmt.Fprintf(os.Stdout, "Content-Digest: %s\n", digest)
	}

	fmt.Fprintf(os.Stdout, "Signature-Agent: %s\n", agentHeader)
	fmt.Fprintf(os.Stdout, "Signature-Input: %s=%s\n", *label, input)
	fmt.Fprintf(os.Stdout, "Signature: %s=:%s:\n", *label, base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(base.String()))))

	return nil
}
