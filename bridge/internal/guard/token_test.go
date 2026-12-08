package guard

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vectorDoc struct {
	Schema             string            `json:"schema"`
	Algo               string            `json:"algo"`
	Keyring            map[string]string `json:"keyring"`
	Kid                string            `json:"kid"`
	Token              string            `json:"token"`
	ActionJSON         string            `json:"action_json"`
	ExpectedActionHash string            `json:"expected_action_hash"`
	VerifyNow          int64             `json:"verify_now"`
	ExpectedAud        string            `json:"expected_aud"`
}

func loadVector(t *testing.T) (vectorDoc, map[string]ed25519.PublicKey) {
	t.Helper()
	raw, err := os.ReadFile("testdata/token_v2_vector.json")
	if err != nil {
		t.Fatalf("missing testdata/token_v2_vector.json (run `make vectors`): %v", err)
	}
	var doc vectorDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	kr, err := ParseKeyringHex(doc.Keyring)
	if err != nil {
		t.Fatalf("ParseKeyringHex failed: %v", err)
	}
	if len(kr) < 2 {
		t.Fatal("keyring must have >= 2 keys for rotation testing")
	}
	return doc, kr
}

func TestVectorVerifyAndBindAction(t *testing.T) {
	v, kr := loadVector(t)
	claims, err := VerifyTokenV2(kr, v.Token, v.ExpectedAud, v.VerifyNow)
	if err != nil {
		t.Fatalf("VerifyTokenV2 failed on reference vector: %v", err)
	}
	act, err := BindAction([]byte(v.ActionJSON), claims)
	if err != nil {
		t.Fatalf("BindAction failed: %v", err)
	}
	ex, err := ParseShellExec(act)
	if err != nil {
		t.Fatalf("ParseShellExec failed: %v", err)
	}
	if ex.Command != "pytest" || ex.Cwd != "/workspace" {
		t.Fatalf("unexpected ShellExec: %+v", ex)
	}
}

func TestVectorTamperAndMalleabilityRejected(t *testing.T) {
	v, kr := loadVector(t)
	parts := strings.Split(v.Token, ".")

	// 1. Kid header swap rejected (kid is signed)
	var otherKid string
	for kid := range kr {
		if kid != parts[1] {
			otherKid = kid
			break
		}
	}
	swapped := "v2." + otherKid + "." + parts[2] + "." + parts[3]
	if _, err := VerifyTokenV2(kr, swapped, v.ExpectedAud, v.VerifyNow); RejectCode(err) != "bad_signature" {
		t.Fatalf("expected bad_signature on kid swap, got %v", err)
	}

	// 2. Payload 1-byte tamper rejected
	flip := byte('A')
	if parts[2][len(parts[2])-1] == 'A' {
		flip = 'B'
	}
	tampered := "v2." + parts[1] + "." + parts[2][:len(parts[2])-1] + string(flip) + "." + parts[3]
	if _, err := VerifyTokenV2(kr, tampered, v.ExpectedAud, v.VerifyNow); RejectCode(err) != "bad_signature" {
		t.Fatalf("expected bad_signature on payload tamper, got %v", err)
	}

	// 3. Base64url malleability on last signature char rejected by Strict()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := parts[3][len(parts[3])-1]
	idx := strings.IndexByte(alphabet, last)
	alt := alphabet[(idx/16)*16+((idx%16)+1)%16]
	malleated := "v2." + parts[1] + "." + parts[2] + "." + parts[3][:len(parts[3])-1] + string(alt)
	if _, err := VerifyTokenV2(kr, malleated, v.ExpectedAud, v.VerifyNow); RejectCode(err) != "malformed_token" {
		t.Fatalf("expected malformed_token on base64url malleability, got %v", err)
	}

	// 4. Action bytes mismatch rejected
	claims, err := VerifyTokenV2(kr, v.Token, v.ExpectedAud, v.VerifyNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BindAction([]byte(`{"args":{},"tool_name":"shell.exec"}`), claims); RejectCode(err) != "action_hash_mismatch" {
		t.Fatalf("expected action_hash_mismatch, got %v", err)
	}
}

func TestReplayCacheAllowOnceAndFailClosed(t *testing.T) {
	rc := NewReplayCache(1)
	if err := rc.Admit("jti-1", 2000, 1000); err != nil {
		t.Fatal(err)
	}
	if err := rc.Admit("jti-1", 2000, 1500); RejectCode(err) != "replay" {
		t.Fatalf("expected replay, got %v", err)
	}
	if err := rc.Admit("jti-2", 2000, 1500); RejectCode(err) != "replay_cache_full" {
		t.Fatalf("expected replay_cache_full, got %v", err)
	}
	// After expiration, slot is pruned
	if err := rc.Admit("jti-2", 3000, 2000); err != nil {
		t.Fatalf("expected expired entry to be pruned, got %v", err)
	}
}
