package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/spool"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/identity"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/repoint"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func newRepointAgent(t *testing.T, home, oldServer, oldPub string, httpClient *http.Client) (*Agent, *identity.SecretStore) {
	t.Helper()
	cfg := config.Config{
		Profile:          config.ProfileUnified,
		Mode:             config.ModeFull,
		Version:          "5.0.0-test",
		AgentHome:        home,
		IdentityDir:      home,
		DeviceName:       "host-1",
		TokenFile:        filepath.Join(home, "token.json"),
		SecretFile:       filepath.Join(home, "secret.json"),
		EnrollTokenFile:  filepath.Join(home, "enroll.token"),
		ManifestPubKey:   oldPub,
		ServerURL:        oldServer,
		GuardEnrollURL:   oldServer + "/enroll/enroll",
		GuardCommandsURL: oldServer + "/telemetry/commands",
		ReportURL:        oldServer + "/telemetry/report",
		AckURL:           oldServer + "/telemetry/commands/ack",
		CSRURL:           oldServer + "/enroll/csr",
	}
	secretStore := identity.NewSecretStore(cfg.SecretFile)
	if err := secretStore.Save(identity.Secret{
		AgentID: "old-agent-id", AgentSecret: "old-secret", ServerURL: oldServer,
	}); err != nil {
		t.Fatal(err)
	}
	client := transport.New(httpClient)
	if client == nil {
		client = transport.New(nil)
	}
	// Do not inherit proxy environment variables in tests.
	if httpClient != nil {
		client.HTTP = httpClient
	}
	return &Agent{
		cfg:         cfg,
		store:       identity.NewStore(cfg.TokenFile),
		secretStore: secretStore,
		client:      client,
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, secretStore
}

func signRepoint(t *testing.T, priv ed25519.PrivateKey, payload repoint.Payload) (string, string) {
	t.Helper()
	msg, err := repoint.BuildMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	return msg, hex.EncodeToString(ed25519.Sign(priv, []byte(msg)))
}

func TestHandleRepointStagesSignedCommandAndRejectsBadOnes(t *testing.T) {
	home := t.TempDir()
	pubOld, privOld := testKeys(t)
	pubNew, _ := testKeys(t)
	oldB64 := base64.StdEncoding.EncodeToString(pubOld)
	a, _ := newRepointAgent(t, home, "https://old.example.com/api/v1", oldB64, nil)
	now := time.Now().UTC()
	payload := repoint.Payload{
		Action:            repoint.Action,
		RequestID:         "7",
		AgentID:           "old-agent-id",
		Hostname:          "host-1",
		CurrentBrainURL:   "https://old.example.com/api/v1",
		NewBrainURL:       "https://new.example.com/api/v1",
		NewManifestPubKey: base64.StdEncoding.EncodeToString(pubNew),
		IssuedAt:          now.Format(time.RFC3339),
		ExpiresAt:         now.Add(30 * time.Minute).Format(time.RFC3339),
		Nonce:             "abcdef0123456789abcdef0123456789",
	}
	msg, sig := signRepoint(t, privOld, payload)

	if err := a.handleRepoint(transport.Command{
		Command: "REPOINT_BRAIN", RepointPayload: msg, RepointSig: sig,
	}); err != nil {
		t.Fatalf("valid repoint rejected: %v", err)
	}
	if _, ok, err := repoint.LoadRecord(filepath.Join(home, repoint.PendingFile)); err != nil || !ok {
		t.Fatalf("pending not staged: ok=%v err=%v", ok, err)
	}

	// Wrong agent id must be rejected (signature is valid, binding is not).
	wrong := payload
	wrong.Nonce = "11111111111111111111111111111111"
	wrong.AgentID = "another-agent"
	msgWrong, sigWrong := signRepoint(t, privOld, wrong)
	if err := a.handleRepoint(transport.Command{
		Command: "REPOINT_BRAIN", RepointPayload: msgWrong, RepointSig: sigWrong,
	}); err == nil {
		t.Fatal("repoint for another agent accepted")
	}

	// Wrong current Brain URL must be rejected.
	wrongCurrent := payload
	wrongCurrent.Nonce = "22222222222222222222222222222222"
	wrongCurrent.CurrentBrainURL = "https://elsewhere.example.com/api/v1"
	msgCurrent, sigCurrent := signRepoint(t, privOld, wrongCurrent)
	if err := a.handleRepoint(transport.Command{
		Command: "REPOINT_BRAIN", RepointPayload: msgCurrent, RepointSig: sigCurrent,
	}); err == nil {
		t.Fatal("repoint with wrong current Brain accepted")
	}

	// Tampered payload with the old signature must fail.
	tampered := strings.Replace(msg, "new.example.com", "evil.example.com", 1)
	if err := a.handleRepoint(transport.Command{
		Command: "REPOINT_BRAIN", RepointPayload: tampered, RepointSig: sig,
	}); err == nil {
		t.Fatal("tampered repoint accepted")
	}
	if err := os.Remove(filepath.Join(home, repoint.PendingFile)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	expired := payload
	expired.Nonce = "33333333333333333333333333333333"
	expired.IssuedAt = now.Add(-2 * time.Hour).Format(time.RFC3339)
	expired.ExpiresAt = now.Add(-time.Hour).Format(time.RFC3339)
	msgExpired, sigExpired := signRepoint(t, privOld, expired)
	if err := a.handleRepoint(transport.Command{
		Command: "REPOINT_BRAIN", RepointPayload: msgExpired, RepointSig: sigExpired,
	}); err == nil {
		t.Fatal("expired repoint accepted")
	}
}

func TestEnsureIdentityAppliesStagedRepointAndPersistsState(t *testing.T) {
	home := t.TempDir()
	pubOld, privOld := testKeys(t)
	pubNew, _ := testKeys(t)
	oldB64 := base64.StdEncoding.EncodeToString(pubOld)
	newB64 := base64.StdEncoding.EncodeToString(pubNew)
	oldServer := "https://old.example.com/api/v1"

	var enrollPayload map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/enroll/enroll":
			_ = json.NewDecoder(r.Body).Decode(&enrollPayload)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"agent_id":"new-agent-id","agent_secret":"new-secret"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	newBase := srv.URL + "/api/v1"
	httpClient := srv.Client()
	httpClient.Transport = &http.Transport{
		Proxy:           nil,
		TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
	}

	a, secretStore := newRepointAgent(t, home, oldServer, oldB64, httpClient)
	if err := os.WriteFile(a.cfg.EnrollTokenFile, []byte("new-one-time-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	payload := repoint.Payload{
		Action:            repoint.Action,
		RequestID:         "9",
		AgentID:           "old-agent-id",
		Hostname:          "host-1",
		CurrentBrainURL:   oldServer,
		NewBrainURL:       newBase,
		NewManifestPubKey: newB64,
		IssuedAt:          now.Format(time.RFC3339),
		ExpiresAt:         now.Add(30 * time.Minute).Format(time.RFC3339),
		Nonce:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	msg, sig := signRepoint(t, privOld, payload)
	if changed, err := repoint.Stage(home, msg, sig, now); err != nil || !changed {
		t.Fatalf("stage: changed=%v err=%v", changed, err)
	}

	if err := a.EnsureIdentity(context.Background()); err != nil {
		t.Fatalf("EnsureIdentity: %v", err)
	}
	if enrollPayload["enroll_key"] != "new-one-time-token" ||
		enrollPayload["hostname"] != "host-1" ||
		enrollPayload["agent_type"] != "unified" {
		t.Fatalf("unexpected enroll payload: %+v", enrollPayload)
	}
	sec, err := secretStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if sec.AgentID != "new-agent-id" || sec.AgentSecret != "new-secret" || sec.ServerURL != newBase {
		t.Fatalf("new identity mismatch: %+v", sec)
	}
	if a.client.AgentID != "new-agent-id" || a.client.Token != "new-secret" {
		t.Fatalf("client credentials not switched")
	}
	if a.cfg.ServerURL != newBase || a.cfg.ManifestPubKey != newB64 {
		t.Fatalf("config not switched: server=%q pubkey=%q", a.cfg.ServerURL, a.cfg.ManifestPubKey)
	}
	if a.cfg.GuardEnrollURL != newBase+"/enroll/enroll" ||
		a.cfg.ReportURL != newBase+"/telemetry/report" {
		t.Fatalf("derived URLs wrong: enroll=%q report=%q", a.cfg.GuardEnrollURL, a.cfg.ReportURL)
	}
	if _, err := os.Stat(filepath.Join(home, repoint.PendingFile)); !os.IsNotExist(err) {
		t.Fatal("pending file not removed after apply")
	}
	if _, err := os.Stat(filepath.Join(home, repoint.StateFile)); err != nil {
		t.Fatalf("state file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "repoint.backup")); !os.IsNotExist(err) {
		t.Fatal("old identity backup not removed after commit")
	}

	// Next boot: env/config still carry the old Brain URL/key, the signed
	// applied state must keep the agent on the new Brain and new key.
	t.Setenv("AEGIS_AGENT_PROFILE", "unified")
	t.Setenv("AEGIS_MANIFEST_PUBKEY", oldB64)
	t.Setenv("AEGIS_BRAIN_URL", "https://old.example.com")
	t.Setenv("AEGIS_IDENTITY_DIR", home)
	t.Setenv("AEGIS_AGENT_HOME", home)
	t.Setenv("AEGIS_ENROLL_TOKEN_FILE", a.cfg.EnrollTokenFile)
	loaded, err := config.Load(config.Options{Profile: "unified", AgentHome: home, ConfigFile: filepath.Join(home, "config.json")})
	if err != nil {
		t.Fatalf("config.Load after repoint: %v", err)
	}
	if loaded.ServerURL != newBase || loaded.ManifestPubKey != newB64 {
		t.Fatalf("boot state not applied: server=%q pubkey=%q", loaded.ServerURL, loaded.ManifestPubKey)
	}
	if loaded.GuardEnrollURL != newBase+"/enroll/enroll" {
		t.Fatalf("boot endpoint not derived: %q", loaded.GuardEnrollURL)
	}
}

func newRepointTestServer(t *testing.T) (*httptest.Server, *http.Client, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/enroll/enroll" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"agent_id":"new-agent-id","agent_secret":"new-secret"}`)
	}))
	httpClient := srv.Client()
	httpClient.Transport = &http.Transport{
		Proxy:           nil,
		TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
	}
	return srv, httpClient, srv.URL + "/api/v1"
}

func TestEnsureIdentityRotatesSpoolKeyOnRepoint(t *testing.T) {
	home := t.TempDir()
	pubOld, privOld := testKeys(t)
	pubNew, _ := testKeys(t)
	oldB64 := base64.StdEncoding.EncodeToString(pubOld)
	newB64 := base64.StdEncoding.EncodeToString(pubNew)
	oldServer := "https://old.example.com/api/v1"
	srv, httpClient, newBase := newRepointTestServer(t)
	defer srv.Close()
	a, _ := newRepointAgent(t, home, oldServer, oldB64, httpClient)
	a.cfg.SpoolFile = filepath.Join(home, "spool", "events.spool")
	a.cfg.SpoolMaxBytes = 1 << 20
	queued, err := spool.New(a.cfg.SpoolFile, "old-secret", a.cfg.SpoolMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"event_type":"PROCESS_CREATED","pid":7}`)
	if err := queued.Append(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.cfg.EnrollTokenFile, []byte("new-one-time-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	msg, sig := signRepoint(t, privOld, repoint.Payload{
		Action: repoint.Action, RequestID: "21", AgentID: "old-agent-id", Hostname: "host-1",
		CurrentBrainURL: oldServer, NewBrainURL: newBase, NewManifestPubKey: newB64,
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(30 * time.Minute).Format(time.RFC3339),
		Nonce: "cccccccccccccccccccccccccccccccc",
	})
	if _, err := repoint.Stage(home, msg, sig, now); err != nil {
		t.Fatal(err)
	}
	if err := a.EnsureIdentity(context.Background()); err != nil {
		t.Fatalf("EnsureIdentity: %v", err)
	}
	fromNew, err := spool.New(a.cfg.SpoolFile, "new-secret", a.cfg.SpoolMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fromNew.ReadAll()
	if err != nil || len(got) != 1 || string(got[0]) != string(payload) {
		t.Fatalf("rotated spool with new key = %q err=%v", got, err)
	}
	fromOld, err := spool.New(a.cfg.SpoolFile, "old-secret", a.cfg.SpoolMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fromOld.ReadAll(); !errors.Is(err, spool.ErrCorrupt) {
		t.Fatalf("old key still reads spool after repoint: %v", err)
	}
	raw, err := os.ReadFile(a.cfg.SpoolFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "PROCESS_CREATED") {
		t.Fatal("rotated spool contains plaintext")
	}
}

func TestEnsureIdentityRotationFailureRollsBackRepoint(t *testing.T) {
	home := t.TempDir()
	pubOld, privOld := testKeys(t)
	pubNew, _ := testKeys(t)
	oldB64 := base64.StdEncoding.EncodeToString(pubOld)
	newB64 := base64.StdEncoding.EncodeToString(pubNew)
	oldServer := "https://old.example.com/api/v1"
	srv, httpClient, newBase := newRepointTestServer(t)
	defer srv.Close()
	a, secretStore := newRepointAgent(t, home, oldServer, oldB64, httpClient)
	a.cfg.SpoolFile = filepath.Join(home, "spool", "events.spool")
	a.cfg.SpoolMaxBytes = 1 << 20
	unknown, err := spool.New(a.cfg.SpoolFile, "unrelated-secret", a.cfg.SpoolMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := unknown.Append([]byte(`{"event_type":"PROCESS_CREATED","pid":9}`)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(a.cfg.SpoolFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.cfg.EnrollTokenFile, []byte("new-one-time-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	msg, sig := signRepoint(t, privOld, repoint.Payload{
		Action: repoint.Action, RequestID: "22", AgentID: "old-agent-id", Hostname: "host-1",
		CurrentBrainURL: oldServer, NewBrainURL: newBase, NewManifestPubKey: newB64,
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(30 * time.Minute).Format(time.RFC3339),
		Nonce: "dddddddddddddddddddddddddddddddd",
	})
	if _, err := repoint.Stage(home, msg, sig, now); err != nil {
		t.Fatal(err)
	}
	err = a.EnsureIdentity(context.Background())
	if err == nil {
		t.Fatal("rotation failure was not surfaced")
	}
	if !strings.Contains(err.Error(), "spool key rotation failed") || !strings.Contains(err.Error(), "old identity restored") {
		t.Fatalf("unexpected rotation error: %v", err)
	}
	sec, loadErr := secretStore.Load()
	if loadErr != nil {
		t.Fatalf("old secret not restored: %v", loadErr)
	}
	if sec.AgentID != "old-agent-id" || sec.AgentSecret != "old-secret" {
		t.Fatalf("old identity mismatch after rotation failure: %+v", sec)
	}
	if a.client.Token != "old-secret" || a.cfg.ServerURL != oldServer {
		t.Fatalf("old config/client not restored: token=%q server=%q", a.client.Token, a.cfg.ServerURL)
	}
	after, err := os.ReadFile(a.cfg.SpoolFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed rotation modified the spool file")
	}
	if _, err := os.Stat(filepath.Join(home, repoint.PendingFile)); err != nil {
		t.Fatalf("pending repoint must remain for retry: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, repoint.StateFile)); !os.IsNotExist(err) {
		t.Fatal("state file written on failed repoint rotation")
	}
}

func TestEnsureIdentityRollsBackOnEnrollFailure(t *testing.T) {
	home := t.TempDir()
	pubOld, privOld := testKeys(t)
	oldB64 := base64.StdEncoding.EncodeToString(pubOld)
	oldServer := "https://old.example.com/api/v1"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"detail":"invalid or expired enrollment token"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	httpClient := srv.Client()
	httpClient.Transport = &http.Transport{
		Proxy: nil, TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
	}
	newBase := srv.URL + "/api/v1"
	a, secretStore := newRepointAgent(t, home, oldServer, oldB64, httpClient)
	if err := os.WriteFile(a.cfg.EnrollTokenFile, []byte("expired-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	msg, sig := signRepoint(t, privOld, repoint.Payload{
		Action:          repoint.Action,
		RequestID:       "10",
		AgentID:         "old-agent-id",
		Hostname:        "host-1",
		CurrentBrainURL: oldServer,
		NewBrainURL:     newBase,
		IssuedAt:        now.Format(time.RFC3339),
		ExpiresAt:       now.Add(30 * time.Minute).Format(time.RFC3339),
		Nonce:           "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	})
	if _, err := repoint.Stage(home, msg, sig, now); err != nil {
		t.Fatal(err)
	}
	err := a.EnsureIdentity(context.Background())
	if err == nil {
		t.Fatal("enrollment failure was not surfaced")
	}
	if !strings.Contains(err.Error(), "old identity restored") {
		t.Fatalf("unexpected error: %v", err)
	}
	sec, loadErr := secretStore.Load()
	if loadErr != nil {
		t.Fatalf("old secret not restored: %v", loadErr)
	}
	if sec.AgentID != "old-agent-id" || sec.AgentSecret != "old-secret" || sec.ServerURL != oldServer {
		t.Fatalf("old identity mismatch: %+v", sec)
	}
	if a.cfg.ServerURL != oldServer || a.cfg.ManifestPubKey != oldB64 {
		t.Fatalf("old config not restored: server=%q", a.cfg.ServerURL)
	}
	if a.client.AgentID != "old-agent-id" || a.client.Token != "old-secret" {
		t.Fatalf("old client credentials not restored")
	}
	if _, err := os.Stat(filepath.Join(home, repoint.PendingFile)); err != nil {
		t.Fatalf("pending repoint must remain for retry: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, repoint.StateFile)); !os.IsNotExist(err) {
		t.Fatal("state file written on failed repoint")
	}
	if _, err := os.Stat(filepath.Join(home, "repoint.backup")); !os.IsNotExist(err) {
		t.Fatal("backup dir left after rollback")
	}
}
