package repoint

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func testPayload(now time.Time) Payload {
	return Payload{
		Action:          Action,
		RequestID:       "42",
		AgentID:         "agent-123",
		Hostname:        "host-1",
		CurrentBrainURL: "https://old.example.com/api/v1",
		NewBrainURL:     "https://new.example.com/api/v1",
		IssuedAt:        now.UTC().Format(time.RFC3339),
		ExpiresAt:       now.Add(30 * time.Minute).UTC().Format(time.RFC3339),
		Nonce:           "0123456789abcdef0123456789abcdef",
	}
}

func signed(t *testing.T, priv ed25519.PrivateKey, p Payload) (string, string) {
	t.Helper()
	msg, err := BuildMessage(p)
	if err != nil {
		t.Fatal(err)
	}
	sig := hex.EncodeToString(ed25519.Sign(priv, []byte(msg)))
	return msg, sig
}

func TestRoundTripAndVerify(t *testing.T) {
	now := time.Now().UTC()
	pub, priv := newKey(t)
	p := testPayload(now)
	msg, sig := signed(t, priv, p)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	got, err := ParseMessage(msg)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got != p {
		t.Fatalf("round trip mismatch:\n got=%+v\nwant=%+v", got, p)
	}
	parsed, err := VerifyAndParse(msg, sig, pubB64, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if parsed.NewBrainURL != p.NewBrainURL {
		t.Fatalf("new URL = %q", parsed.NewBrainURL)
	}

	tampered := strings.Replace(msg, "new.example.com", "evil.example.com", 1)
	if _, err := VerifyAndParse(tampered, sig, pubB64, now); err == nil {
		t.Fatal("tampered payload accepted")
	}
	if _, err := VerifyAndParse(msg, sig, pubB64, now.Add(31*time.Minute)); err == nil {
		t.Fatal("expired payload accepted")
	}
}

func TestValidationRejectsDowngradeAndOddFields(t *testing.T) {
	now := time.Now().UTC()
	pub, priv := newKey(t)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	httpPayload := testPayload(now)
	httpPayload.NewBrainURL = "http://new.example.com/api/v1"
	if _, err := BuildMessage(httpPayload); err == nil {
		t.Fatal("http new_brain_url accepted")
	}

	relative := testPayload(now)
	relative.CurrentBrainURL = "https://old.example.com/api/v1/"
	if _, err := BuildMessage(relative); err == nil {
		t.Fatal("trailing slash URL accepted")
	}

	badKey := testPayload(now)
	badKey.NewManifestPubKey = "not-base64"
	if _, err := BuildMessage(badKey); err == nil {
		t.Fatal("invalid new_manifest_pubkey accepted")
	}

	notCanonical := strings.Replace(p(priv, now), "request_id=42", "request_id=043", 1)
	if _, err := VerifyAndParse(notCanonical, "", pubB64, now); err == nil {
		t.Fatal("invalid signature accepted")
	}
}

func p(priv ed25519.PrivateKey, now time.Time) string {
	msg, _ := BuildMessage(testPayload(now))
	sig := ed25519.Sign(priv, []byte(msg))
	_ = sig
	return msg
}

func TestStageIsIdempotentAndReplacesWithNewer(t *testing.T) {
	now := time.Now().UTC()
	_, priv := newKey(t)
	dir := t.TempDir()

	first := testPayload(now)
	msg1, sig1 := signed(t, priv, first)
	changed, err := Stage(dir, msg1, sig1, now)
	if err != nil || !changed {
		t.Fatalf("first stage: changed=%v err=%v", changed, err)
	}
	changed, err = Stage(dir, msg1, sig1, now)
	if err != nil || changed {
		t.Fatalf("duplicate stage: changed=%v err=%v", changed, err)
	}

	older := testPayload(now.Add(-10 * time.Second))
	msgOld, sigOld := signed(t, priv, older)
	if _, err := Stage(dir, msgOld, sigOld, now); err == nil {
		t.Fatal("older payload replaced newer staged payload")
	}

	sameIssued := testPayload(now)
	sameIssued.Nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sameIssued.ExpiresAt = now.Add(45 * time.Minute).UTC().Format(time.RFC3339)
	msgSame, sigSame := signed(t, priv, sameIssued)
	if _, err := Stage(dir, msgSame, sigSame, now); err == nil {
		t.Fatal("different payload with the same issued_at replaced the pending payload")
	}

	newer := testPayload(now.Add(10 * time.Second))
	newer.Nonce = "fedcba9876543210fedcba9876543210"
	msgNew, sigNew := signed(t, priv, newer)
	changed, err = Stage(dir, msgNew, sigNew, now)
	if err != nil || !changed {
		t.Fatalf("newer stage: changed=%v err=%v", changed, err)
	}
	rec, ok, err := LoadRecord(filepath.Join(dir, PendingFile))
	if err != nil || !ok || rec.Payload != msgNew {
		t.Fatalf("pending not updated: ok=%v err=%v", ok, err)
	}
	if err := RemovePending(dir); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := LoadRecord(filepath.Join(dir, PendingFile)); ok {
		t.Fatal("pending file still present")
	}
}

func TestStateVerifyUsesPinnedOrPreviousKey(t *testing.T) {
	now := time.Now().UTC()
	pubOld, privOld := newKey(t)
	pubNew, _ := newKey(t)
	oldB64 := base64.StdEncoding.EncodeToString(pubOld)
	newB64 := base64.StdEncoding.EncodeToString(pubNew)
	dir := t.TempDir()

	payload := testPayload(now)
	payload.NewManifestPubKey = newB64
	msg, sig := signed(t, privOld, payload)
	if err := WriteState(dir, msg, sig, oldB64, now); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, StateFile)

	got, ok, err := VerifyState(path, oldB64)
	if err != nil || !ok || got.NewManifestPubKey != newB64 {
		t.Fatalf("verify with old key: ok=%v err=%v", ok, err)
	}
	if _, ok, err := VerifyState(path, newB64); err != nil || !ok {
		t.Fatalf("verify with new key via SignedBy: ok=%v err=%v", ok, err)
	}
	bad := strings.Replace(msg, "new.example.com", "evil.example.com", 1)
	if err := WriteState(dir, bad, sig, oldB64, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyState(path, oldB64); err == nil {
		t.Fatal("tampered state accepted")
	}
	if _, ok, err := VerifyState(filepath.Join(dir, "missing.json"), oldB64); err != nil || ok {
		t.Fatalf("missing state: ok=%v err=%v", ok, err)
	}
}
