package webbotauth

// The key's private half is printed in a specification, so anyone can sign with it.
// draft-ietf-webbotauth-httpsig-protocol §6.8 says to reject it.
const reasonSpecTestKey = "published specification test key"

// specTestKeys are the RFC 7638 thumbprints of the published test-vector keys.
var specTestKeys = map[string]struct{}{
	// RFC 9421 B.1.4 test-key-ed25519, also the draft's example key.
	"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U": {},
	// RFC 9421 B.1.3 test-key-ecc-p256.
	"ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI": {},
	// RFC 9421 B.1.1 test-key-rsa.
	"BHj8s0GPnMEQtkaULIM-PLgEhLBbuGUQ1vMxmBWZzEo": {},
	// RFC 9421 B.1.2 test-key-rsa-pss, also the draft's D.2 browser keyid.
	"oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA": {},
}
