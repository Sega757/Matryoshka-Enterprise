package guard

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"
)

const (
	MinTTLSeconds   = 30
	MaxTTLSeconds   = 60
	MaxSkewSeconds  = 5
	ed25519SigBytes = ed25519.SignatureSize
)

var (
	kidRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	uuidRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	idRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	strictB = base64.RawURLEncoding.Strict()
)

// Claims matches ADR-0017 Capability Token v2 payload structure.
type Claims struct {
	Jti        string `json:"jti"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
	Aud        string `json:"aud"`
	Kid        string `json:"kid"`
	RunID      string `json:"run_id"`
	NodeID     string `json:"node_id"`
	ActionHash string `json:"action_hash"`
}

// ParseKeyringHex validates and decodes a map of kid -> hex-encoded 32-byte Ed25519 public key.
func ParseKeyringHex(raw map[string]string) (map[string]ed25519.PublicKey, error) {
	if len(raw) == 0 {
		return nil, reject("config_empty_keyring", "public keyring must contain at least 1 key")
	}
	kr := make(map[string]ed25519.PublicKey, len(raw))
	for kid, hexPub := range raw {
		if !kidRe.MatchString(kid) {
			return nil, reject("config_bad_kid", kid)
		}
		b, err := hex.DecodeString(strings.TrimSpace(hexPub))
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, reject("config_bad_pubkey", kid)
		}
		kr[kid] = ed25519.PublicKey(b)
	}
	return kr, nil
}

// VerifyTokenV2 verifies Ed25519 signature over ASCII("v2."+kid+"."+b64url_payload)
// BEFORE decoding payload JSON. Requires only public keys (Zero-Trust asymmetric).
func VerifyTokenV2(
	keyring map[string]ed25519.PublicKey,
	token string,
	expectedAud string,
	nowUnix int64,
) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != "v2" {
		return nil, reject("malformed_token", "expected 4-segment v2 token")
	}
	headerKid, payloadSeg, sigSeg := parts[1], parts[2], parts[3]
	if !kidRe.MatchString(headerKid) {
		return nil, reject("malformed_token", "invalid header kid")
	}
	pub, ok := keyring[headerKid]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, reject("unknown_kid", headerKid)
	}

	sig, err := strictB.DecodeString(sigSeg)
	if err != nil {
		return nil, reject("malformed_token", "non-canonical signature base64url")
	}
	if len(sig) != ed25519SigBytes {
		return nil, reject("bad_signature", "signature length != 64")
	}

	signingInput := []byte("v2." + headerKid + "." + payloadSeg)
	if !ed25519.Verify(pub, signingInput, sig) {
		return nil, reject("bad_signature", "Ed25519 verification failed")
	}

	payloadBytes, err := strictB.DecodeString(payloadSeg)
	if err != nil {
		return nil, reject("malformed_token", "non-canonical payload base64url")
	}

	dec := json.NewDecoder(bytes.NewReader(payloadBytes))
	dec.DisallowUnknownFields()
	var c Claims
	if err := dec.Decode(&c); err != nil {
		return nil, reject("bad_claims", "claims JSON decode failed")
	}
	// Reject trailing garbage after closing '}' (dec.More() does NOT catch trailing tokens).
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, reject("bad_claims", "trailing garbage in claims JSON")
	}

	if !uuidRe.MatchString(c.Jti) ||
		!kidRe.MatchString(c.Kid) ||
		!idRe.MatchString(c.Aud) ||
		!idRe.MatchString(c.RunID) ||
		!idRe.MatchString(c.NodeID) ||
		!hex64Re.MatchString(c.ActionHash) ||
		c.Iat <= 0 || c.Exp <= 0 {
		return nil, reject("bad_claims", "claim field validation failed")
	}
	if subtle.ConstantTimeCompare([]byte(c.Kid), []byte(headerKid)) != 1 {
		return nil, reject("kid_mismatch", "header kid != claim kid")
	}

	ttl := c.Exp - c.Iat
	if ttl < MinTTLSeconds || ttl > MaxTTLSeconds {
		return nil, reject("ttl_out_of_range", "ttl outside [30, 60]s")
	}
	if c.Iat > nowUnix+MaxSkewSeconds {
		return nil, reject("not_yet_valid", "iat beyond clock skew")
	}
	if nowUnix >= c.Exp {
		return nil, reject("expired", "token expired")
	}
	if subtle.ConstantTimeCompare([]byte(c.Aud), []byte(expectedAud)) != 1 {
		return nil, reject("audience_mismatch", "unexpected aud")
	}

	return &c, nil
}
