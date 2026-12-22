package transport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestUploadFileSendsMultipartWithAgentIdentity(t *testing.T) {
	var gotAuth, gotAgent, gotCert, gotFilename string
	var gotBytes []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAgent = r.Header.Get("X-Agent-Id")
		gotCert = r.Header.Get("X-Client-Cert-Hash")
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
			http.Error(w, "bad multipart", http.StatusBadRequest)
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			t.Errorf("form file: %v", err)
			http.Error(w, "missing file", http.StatusBadRequest)
			return
		}
		defer file.Close()
		gotFilename = header.Filename
		gotBytes, _ = io.ReadAll(file)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"state":"completed"}`))
	}))
	defer server.Close()

	client := New(server.Client())
	client.SetCredentials("secret", "agent-1", "cert-fingerprint")
	client.MaxAttempts = 1
	pcap := []byte{0xd4, 0xc3, 0xb2, 0xa1, 0x00, 0x01}
	if err := client.UploadFile(context.Background(), server.URL+"/api/v1/capture/sessions/cap_x/upload", "cap_x.pcap", pcap); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret" || gotAgent != "agent-1" || gotCert != "cert-fingerprint" {
		t.Fatalf("header = %q/%q/%q", gotAuth, gotAgent, gotCert)
	}
	if gotFilename != "cap_x.pcap" || string(gotBytes) != string(pcap) {
		t.Fatalf("file = %q (%d bytes)", gotFilename, len(gotBytes))
	}
}

func TestUploadFileRetriesServerErrors(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "temporary", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := New(server.Client())
	client.MaxAttempts = 2
	client.RetryBaseDelay = time.Millisecond
	if err := client.UploadFile(context.Background(), server.URL, "cap.pcap", []byte{1}); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d", attempts.Load())
	}
}

func TestUploadFileDoesNotRetryUnauthorized(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()

	client := New(server.Client())
	client.MaxAttempts = 3
	client.RetryBaseDelay = time.Millisecond
	err := client.UploadFile(context.Background(), server.URL, "cap.pcap", []byte{1})
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("error = %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("attempts = %d", attempts.Load())
	}
}
