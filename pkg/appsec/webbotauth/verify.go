package webbotauth

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dunglas/httpsfv"
)

const (
	ReasonMalformedHeader        = "malformed_header"
	ReasonMissingSignature       = "missing_signature"
	ReasonMissingParameter       = "missing_parameter"
	ReasonNotYetValid            = "not_yet_valid"
	ReasonExpired                = "expired"
	ReasonMissingSignatureAgent  = "missing_signature_agent"
	ReasonSignatureAgentParams   = "signature_agent_parameters"
	ReasonAmbiguousAgent         = "ambiguous_signature_agent"
	ReasonBadSignatureAgent      = "bad_signature_agent"
	ReasonMissingAuthority       = "authority_not_covered"
	ReasonBadComponent           = "bad_component"
	ReasonUnsupportedComponent   = "unsupported_component"
	ReasonUnknownKey             = "unknown_key"
	ReasonKeyNotValidNow         = "key_not_valid_now"
	ReasonUnsupportedAlgorithm   = "unsupported_algorithm"
	ReasonAlgorithmMismatch      = "algorithm_mismatch"
	ReasonBadSignature           = "bad_signature"
	ReasonTooManySignatures      = "too_many_signatures"
	ReasonNonConformantKeyID     = "non_conformant_keyid"
	ReasonMalformedContentDigest = "malformed_content_digest"
	ReasonBodyUnavailable        = "body_unavailable"
	ReasonDigestMismatch         = "digest_mismatch"
)

const tagWebBotAuth = "web-bot-auth"

// Neither the draft nor RFC 9421 sets a cap; this only bounds the cost of requests
// stuffed with fake signatures.
const maxSignatures = 3

type Entry struct {
	Name   string
	URL    string
	Labels []string
}

type KeyMatch struct {
	Entry           *Entry
	Key             *Key
	DirectorySigned bool
	// ViaKid: keyid matched a kid alias, not the thumbprint.
	ViaKid bool
}

// Never by key alone: the draft's §5.4 binds a key to the directory it came from.
type KeyLookup interface {
	Lookup(dirURL, keyid string) (KeyMatch, bool)
	Empty() bool
}

type Verifier struct {
	settings Settings
	keys     KeyLookup
}

func NewVerifier(settings Settings, keys KeyLookup) *Verifier {
	return &Verifier{settings: settings, keys: keys}
}

func (v *Verifier) Verify(r *RequestView, now time.Time) *Result {
	// No directory registered is the common case: skip all parsing.
	if v.keys.Empty() {
		return NoneResult()
	}

	inputs, err := httpsfv.UnmarshalDictionary(r.Header.Values("Signature-Input"))
	if err != nil {
		return &Result{Status: StatusInvalid, Reason: ReasonMalformedHeader}
	}

	type input struct {
		label string
		il    httpsfv.InnerList
	}

	var signed []input

	for _, label := range inputs.Names() {
		m, _ := inputs.Get(label)

		il, ok := m.(httpsfv.InnerList)
		if !ok {
			continue
		}

		if tag, _ := il.Params.Get("tag"); tag == tagWebBotAuth {
			signed = append(signed, input{label, il})
		}
	}

	if len(signed) == 0 {
		return NoneResult()
	}

	sigs, err := httpsfv.UnmarshalDictionary(r.Header.Values("Signature"))
	if err != nil {
		return &Result{Status: StatusInvalid, Reason: ReasonMalformedHeader}
	}

	agents := parseSignatureAgent(r)

	results := make([]SignatureResult, 0, len(signed))

	for i, in := range signed {
		if i >= maxSignatures {
			// Not ignored: a forged signature past the cap must still spoil the result.
			results = append(results, SignatureResult{Label: in.label, Status: StatusUnsupported, Reason: ReasonTooManySignatures})
			continue
		}

		results = append(results, v.verifyOne(r, now, in.label, in.il, sigs, agents))
	}

	return aggregate(results)
}

// signatureAgents holds either form of the header: OpenAI and Cloudflare's verifier use the
// bare string of the earlier drafts, Google and draft -01 the dictionary.
type signatureAgents struct {
	dict *httpsfv.Dictionary
	bare *httpsfv.Item
	// Set when the header is missing or unparsable.
	reason string
}

func parseSignatureAgent(r *RequestView) signatureAgents {
	lines := r.Header.Values("Signature-Agent")
	if len(lines) == 0 {
		return signatureAgents{reason: ReasonMissingSignatureAgent}
	}

	raw := strings.TrimSpace(strings.Join(lines, ", "))
	if strings.HasPrefix(raw, `"`) {
		item, err := httpsfv.UnmarshalItem([]string{raw})
		if err != nil {
			return signatureAgents{reason: ReasonMalformedHeader}
		}

		return signatureAgents{bare: &item}
	}

	dict, err := httpsfv.UnmarshalDictionary([]string{raw})
	if err != nil {
		return signatureAgents{reason: ReasonMalformedHeader}
	}

	return signatureAgents{dict: dict}
}

func (v *Verifier) verifyOne(r *RequestView, now time.Time, label string, il httpsfv.InnerList, sigs *httpsfv.Dictionary, agents signatureAgents) SignatureResult {
	sr := SignatureResult{Label: label}

	fail := func(status, reason string) SignatureResult {
		sr.Status, sr.Reason = status, reason
		return sr
	}

	for _, it := range il.Items {
		if s, err := httpsfv.Marshal(it); err == nil {
			sr.Components = append(sr.Components, s)
		}
	}

	sigMember, ok := sigs.Get(label)
	if !ok {
		return fail(StatusInvalid, ReasonMissingSignature)
	}

	sigItem, _ := sigMember.(httpsfv.Item)

	sigBytes, ok := sigItem.Value.([]byte)
	if !ok {
		return fail(StatusInvalid, ReasonMalformedHeader)
	}

	created, okC := param[int64](il.Params, "created")
	expires, okE := param[int64](il.Params, "expires")
	keyid, okK := param[string](il.Params, "keyid")

	if !okC || !okE || !okK {
		return fail(StatusInvalid, ReasonMissingParameter)
	}

	sr.KeyID = keyid
	sr.Created = time.Unix(created, 0)
	sr.Expires = time.Unix(expires, 0)

	if reason := v.checkTime(now, created, expires); reason != "" {
		return fail(StatusInvalid, reason)
	}

	if agents.reason != "" {
		return fail(StatusInvalid, agents.reason)
	}

	dirURL, status, reason := selectAgent(il, agents, label)
	if status != "" {
		return fail(status, reason)
	}

	if !covers(il, "@authority", "@target-uri") {
		return fail(StatusInvalid, ReasonMissingAuthority)
	}

	base, err := buildSignatureBase(il, requestComponent(r, formEncode))
	if err != nil {
		if errors.Is(err, errComponentUnsupported) {
			return fail(StatusUnsupported, ReasonUnsupportedComponent)
		}

		return fail(StatusInvalid, ReasonBadComponent)
	}

	match, ok := v.lookup(dirURL, keyid)
	if !ok {
		return fail(StatusUnknownKey, ReasonUnknownKey)
	}

	if !keyValidAt(match.Key, now.Unix()) {
		return fail(StatusInvalid, ReasonKeyNotValidNow)
	}

	alg, _ := param[string](il.Params, "alg")

	err = VerifySignature(match.Key, alg, base, sigBytes)
	if errors.Is(err, ErrInvalidSignature) && covers(il, "@query-param") {
		// See formEncode. Both encodings stand for the same value, so accepting either one weakens nothing.
		if alt, altErr := buildSignatureBase(il, requestComponent(r, uriComponentEncode)); altErr == nil {
			err = VerifySignature(match.Key, alg, alt, sigBytes)
		}
	}

	switch {
	case err == nil:
	case errors.Is(err, ErrUnsupportedAlgorithm), errors.Is(err, ErrUnsupportedKey):
		return fail(StatusUnsupported, ReasonUnsupportedAlgorithm)
	case errors.Is(err, ErrAlgorithmMismatch):
		return fail(StatusInvalid, ReasonAlgorithmMismatch)
	default:
		return fail(StatusInvalid, ReasonBadSignature)
	}

	if covers(il, "content-digest") {
		bound, status, reason := v.checkBody(r)
		if status != "" {
			return fail(status, reason)
		}

		sr.BodyBound = bound
	}

	sr.Status = StatusValid
	if match.ViaKid {
		sr.Reason = ReasonNonConformantKeyID
	}

	sr.Name = match.Entry.Name
	sr.Directory = match.Entry.URL
	sr.Labels = match.Entry.Labels
	sr.DirectorySigned = match.DirectorySigned

	return sr
}

func (v *Verifier) checkTime(now time.Time, created, expires int64) string {
	skew := int64(v.settings.ClockSkew / time.Second)
	nowSec := now.Unix()

	if created > nowSec+skew {
		return ReasonNotYetValid
	}

	if expires < created {
		return ReasonExpired
	}

	limit := min(expires, created+int64(v.settings.MaxLifetime/time.Second))
	if nowSec > limit+skew {
		return ReasonExpired
	}

	return ""
}

// Intermediaries may relabel, so the member need not carry the signature's label.
func selectAgent(il httpsfv.InnerList, agents signatureAgents, label string) (string, string, string) {
	var (
		keys       []string
		coversBare bool
	)

	for _, it := range il.Items {
		if it.Value != "signature-agent" {
			continue
		}

		if len(it.Params.Names()) == 0 {
			coversBare = true
		}

		if k, ok := it.Params.Get("key"); ok {
			if ks, ok := k.(string); ok {
				keys = append(keys, ks)
			}
		}
	}

	var item httpsfv.Item

	switch {
	case agents.bare != nil && coversBare:
		item = *agents.bare
	case agents.bare != nil, len(keys) == 0:
		return "", StatusInvalid, ReasonMissingSignatureAgent
	default:
		key := label
		if !slices.Contains(keys, label) {
			if len(keys) > 1 {
				return "", StatusInvalid, ReasonAmbiguousAgent
			}

			key = keys[0]
		}

		m, ok := agents.dict.Get(key)
		if !ok {
			return "", StatusInvalid, ReasonMissingSignatureAgent
		}

		if item, ok = m.(httpsfv.Item); !ok {
			return "", StatusInvalid, ReasonBadSignatureAgent
		}
	}

	if len(item.Params.Names()) > 0 {
		// The draft says to ignore such a member: we can neither use nor blame it.
		return "", StatusUnsupported, ReasonSignatureAgentParams
	}

	raw, ok := item.Value.(string)
	if !ok {
		return "", StatusInvalid, ReasonBadSignatureAgent
	}

	dirURL, err := NormalizeURL(raw)
	if err != nil {
		return "", StatusInvalid, ReasonBadSignatureAgent
	}

	return dirURL, "", ""
}

// A bare origin falls back to its well-known directory: the draft's own examples use both forms.
func (v *Verifier) lookup(dirURL, keyid string) (KeyMatch, bool) {
	if m, ok := v.keys.Lookup(dirURL, keyid); ok {
		return m, true
	}

	// NormalizeURL gives a bare origin as "https://host/".
	origin, path, _ := strings.Cut(strings.TrimPrefix(dirURL, "https://"), "/")
	if path != "" {
		return KeyMatch{}, false
	}

	return v.keys.Lookup("https://"+origin+WellKnownPath, keyid)
}

func keyValidAt(k *Key, now int64) bool {
	if k.NotBefore != nil && now < *k.NotBefore {
		return false
	}

	if k.Expires != nil && now >= *k.Expires {
		return false
	}

	return true
}

func (v *Verifier) checkBody(r *RequestView) (bool, string, string) {
	if !r.BodyComplete {
		return v.unavailableBody()
	}

	bound, err := checkDigest(r.Header, r.Body)

	switch {
	case errors.Is(err, errDigestMalformed):
		return false, StatusInvalid, ReasonMalformedContentDigest
	case err != nil && len(r.Body) == 0:
		// The Content-Length we see is the bouncer's, so an empty body may be one it never forwarded.
		return v.unavailableBody()
	case err != nil:
		return false, StatusInvalid, ReasonDigestMismatch
	}

	return bound, "", ""
}

func (v *Verifier) unavailableBody() (bool, string, string) {
	switch v.settings.UnavailableBody {
	case UnavailableBodyIgnore:
		return false, "", ""
	case UnavailableBodyUnsupported:
		return false, StatusUnsupported, ReasonBodyUnavailable
	default:
		return false, StatusInvalid, ReasonBodyUnavailable
	}
}

var statusRank = map[string]int{
	StatusUnknownKey:  1,
	StatusUnsupported: 2,
	StatusInvalid:     3,
}

// Names and labels only when every signature is valid, so a rule matching a name alone cannot be fooled.
func aggregate(results []SignatureResult) *Result {
	res := &Result{Status: StatusValid, Signatures: results}

	worst := 0

	for _, sr := range results {
		if rank := statusRank[sr.Status]; rank > worst {
			worst = rank
			res.Status = sr.Status
			res.Reason = sr.Reason
		}
	}

	if res.Status != StatusValid {
		return res
	}

	for _, sr := range results {
		res.Names = append(res.Names, sr.Name)
		res.Labels = append(res.Labels, sr.Labels...)
	}

	slices.Sort(res.Names)
	res.Names = slices.Compact(res.Names)
	slices.Sort(res.Labels)
	res.Labels = slices.Compact(res.Labels)

	return res
}
