package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/policyapply"
)

// HTTPError preserves the status and a bounded body for actionable logs.
type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	body := strings.TrimSpace(e.Body)
	if body == "" {
		return fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	if len(body) > 512 {
		body = body[:512] + "…"
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, body)
}

// DecoyFile is one C5 DECOY_INSTALL / DECOY_REMOVE / DECOY_INVENTORY payload
// entry (WS-H). Content is only sent on install; inventory/remove carry the
// canary_id and path so the agent never needs the registry.
type DecoyFile struct {
	CanaryID string `json:"canary_id"`
	Path     string `json:"path"`
	Kind     string `json:"kind,omitempty"`
	Content  string `json:"content,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

type Command struct {
	Command         string   `json:"command"`
	DeliveryID      string   `json:"delivery_id,omitempty"`
	AlertID         *int64   `json:"alert_id,omitempty"`
	PID             int      `json:"pid,omitempty"`
	ProcessName     string   `json:"process_name,omitempty"`
	IP              string   `json:"ip,omitempty"`
	Domain          string   `json:"domain,omitempty"`
	DurationSeconds int      `json:"duration_seconds,omitempty"`
	Paths           []string `json:"paths,omitempty"`
	Recursive       *bool    `json:"recursive,omitempty"`
	RulesYARA       string   `json:"rules_yara,omitempty"`
	Targets         []string `json:"targets,omitempty"`
	CIDR            string   `json:"cidr,omitempty"`
	Ports           []int    `json:"ports,omitempty"`
	ProbeTimeout    float64  `json:"probe_timeout,omitempty"`
	URL             string   `json:"url,omitempty"`
	SHA256          string   `json:"sha256,omitempty"`
	Manifest        string   `json:"manifest,omitempty"`
	ManifestSig     string   `json:"manifest_sig,omitempty"`
	Version         string   `json:"version,omitempty"`
	// Signed Brain re-point (REPOINT_BRAIN). The canonical payload is signed by
	// the old Brain's Ed25519 manifest key; no enrollment token is in the payload.
	RepointPayload string `json:"repoint_payload,omitempty"`
	RepointSig     string `json:"repoint_sig,omitempty"`
	// Bounded capture session (WS-R R5). Additive wire fields: the
	// sender (WS-N) fills them, the device clamps to design maxima.
	SessionID  string               `json:"session_id,omitempty"`
	Iface      string               `json:"iface,omitempty"`
	Actor      string               `json:"actor,omitempty"`
	Reason     string               `json:"reason,omitempty"`
	MaxBytes   int64                `json:"max_bytes,omitempty"`
	MaxPackets int                  `json:"max_packets,omitempty"`
	Policy     *policyapply.Request `json:"policy,omitempty"`
	Decoys     []DecoyFile          `json:"decoys,omitempty"`
}

type Ack struct {
	Command    string `json:"command"`
	Status     string `json:"status"`
	Details    string `json:"details,omitempty"`
	AlertID    *int64 `json:"alert_id,omitempty"`
	DeliveryID string `json:"delivery_id,omitempty"`
}

type RegisterRequest struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	AgentType string `json:"agent_type"`
	EnrollKey string `json:"enroll_key"`
	MachineID string `json:"machine_id,omitempty"`
	OSVersion string `json:"os_version,omitempty"`
	CPUModel  string `json:"cpu_model,omitempty"`
	TotalRAM  int64  `json:"total_ram,omitempty"`
	MAC       string `json:"mac_address,omitempty"`
}

type RegisterResponse struct {
	DeviceID    string `json:"device_id"`
	DeviceToken string `json:"device_token"`
	Status      string `json:"status"`
}

type EnrollGuardRequest struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	AgentType string `json:"agent_type"`
	MachineID string `json:"machine_id,omitempty"`
	EnrollKey string `json:"enroll_key"`
}

type EnrollGuardResponse struct {
	AgentID     string `json:"agent_id"`
	AgentSecret string `json:"agent_secret"`
}

// Client is a thin JSON transport. It does not know the agent loop; it only
// applies identity, retry policy and error handling consistently.
type Client struct {
	HTTP           *http.Client
	Token          string
	AgentID        string
	ClientCert     string // SHA-256 fingerprint, sent as X-Client-Cert-Hash
	MaxAttempts    int
	RetryBaseDelay time.Duration
	// MaxRetryDelay e' il tetto che il client accetta di aspettare, anche se
	// il server chiede di piu': un Retry-After assurdo non deve bloccare un
	// agente per ore.
	MaxRetryDelay time.Duration
	// RetryJitter e' la frazione di rumore applicata ai backoff calcolati in
	// locale (0.25 = +-25%), cosi' 15 agenti che ricevono 429 insieme non
	// ripartono nello stesso istante.
	RetryJitter float64
	// Log, when set, receives the once-per-client clamp diagnostic
	// (G1): a server-advised wait beyond the ceiling is usually clock
	// skew, and the operator should hear about it exactly once.
	Log       *slog.Logger
	clampOnce sync.Once
}

func New(httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{
		HTTP:           httpClient,
		MaxAttempts:    5,
		RetryBaseDelay: time.Second,
		MaxRetryDelay:  60 * time.Second,
		RetryJitter:    0.25,
	}
}

func (c *Client) SetCredentials(token, agentID, clientCertHeader string) {
	c.Token = token
	c.AgentID = agentID
	c.ClientCert = clientCertHeader
}

func (c *Client) PostJSON(ctx context.Context, endpoint string, payload, out any) error {
	return c.DoJSON(ctx, http.MethodPost, endpoint, payload, out)
}

func (c *Client) DoJSON(ctx context.Context, method, endpoint string, payload, out any) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return fmt.Errorf("endpoint vuoto")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal payload: %w", err)
		}
	}

	attempts := c.MaxAttempts
	if attempts < 1 {
		attempts = 1
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
		if err != nil {
			return fmt.Errorf("richiesta HTTP: %w", err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		if c.AgentID != "" {
			req.Header.Set("X-Agent-Id", c.AgentID)
		}
		if c.ClientCert != "" {
			req.Header.Set("X-Client-Cert-Hash", c.ClientCert)
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
			if attempt == attempts {
				return fmt.Errorf("trasporto: %w", err)
			}
			if err := wait(ctx, c.retryDelay(attempt)); err != nil {
				return err
			}
			continue
		}

		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if attempt == attempts {
				return fmt.Errorf("lettura risposta: %w", readErr)
			}
			if err := wait(ctx, c.retryDelay(attempt)); err != nil {
				return err
			}
			continue
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(data) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return fmt.Errorf("decode risposta: %w", err)
				}
			}
			return nil
		}

		httpErr := &HTTPError{StatusCode: resp.StatusCode, Body: string(data)}
		if !retryableStatus(resp.StatusCode) || attempt == attempts {
			return httpErr
		}
		lastErr = httpErr
		// 429 e 503 dicono quando tornare: ignorare l'header e' il motivo per
		// cui 15 agenti in enroll dallo stesso IP finivano in retry
		// sincronizzato e nessuno entrava.
		if err := wait(ctx, c.retryDelayFor(attempt, resp.Header, time.Now())); err != nil {
			return err
		}
	}
	return lastErr
}

// UploadFile posts one multipart file (field "file") using the same identity
// headers and retry policy as JSON calls. Capture pcaps use this path.
func (c *Client) UploadFile(ctx context.Context, endpoint, filename string, content []byte) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return fmt.Errorf("endpoint vuoto")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(filename) == "" {
		filename = "capture.pcap"
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		return fmt.Errorf("multipart capture: %w", err)
	}
	if _, err := part.Write(content); err != nil {
		return fmt.Errorf("multipart capture: %w", err)
	}
	if err := mw.Close(); err != nil {
		return fmt.Errorf("multipart capture: %w", err)
	}
	body := buf.Bytes()
	contentType := mw.FormDataContentType()

	attempts := c.MaxAttempts
	if attempts < 1 {
		attempts = 1
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("richiesta HTTP: %w", err)
		}
		req.Header.Set("Content-Type", contentType)
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		if c.AgentID != "" {
			req.Header.Set("X-Agent-Id", c.AgentID)
		}
		if c.ClientCert != "" {
			req.Header.Set("X-Client-Cert-Hash", c.ClientCert)
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
			if attempt == attempts {
				return fmt.Errorf("trasporto: %w", err)
			}
			if err := wait(ctx, c.retryDelay(attempt)); err != nil {
				return err
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if attempt == attempts {
				return fmt.Errorf("lettura risposta: %w", readErr)
			}
			if err := wait(ctx, c.retryDelay(attempt)); err != nil {
				return err
			}
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		httpErr := &HTTPError{StatusCode: resp.StatusCode, Body: string(data)}
		if !retryableStatus(resp.StatusCode) || attempt == attempts {
			return httpErr
		}
		lastErr = httpErr
		if err := wait(ctx, c.retryDelayFor(attempt, resp.Header, time.Now())); err != nil {
			return err
		}
	}
	return lastErr
}

func (c *Client) Commands(ctx context.Context, endpoint, deviceID string) ([]Command, error) {
	return c.commandsURL(ctx, endpoint, deviceID)
}

func (c *Client) CommandsBatch(ctx context.Context, endpoint, deviceID string) ([]Command, error) {
	return c.commandsURL(ctx, strings.TrimRight(endpoint, "/")+"/batch", deviceID)
}

func (c *Client) commandsURL(ctx context.Context, endpoint, deviceID string) ([]Command, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return nil, fmt.Errorf("URL comandi: %w", err)
	}
	if deviceID == "" {
		return nil, fmt.Errorf("device_id mancante")
	}
	q := u.Query()
	// Guard's legacy endpoint uses X-Agent-Id; unified agent needs device_id.
	if q.Get("agent_id") == "" {
		q.Set("device_id", deviceID)
	}
	q.Set("n", "50")
	u.RawQuery = q.Encode()

	var commands []Command
	if err := c.DoJSON(ctx, http.MethodGet, u.String(), nil, &commands); err != nil {
		return nil, err
	}
	return commands, nil
}

func (c *Client) Ack(ctx context.Context, endpoint string, ack Ack) error {
	return c.PostJSON(ctx, endpoint, ack, nil)
}

func (c *Client) EnrollGuard(ctx context.Context, endpoint string, req EnrollGuardRequest) (EnrollGuardResponse, error) {
	var out EnrollGuardResponse
	if err := c.PostJSON(ctx, endpoint, req, &out); err != nil {
		return EnrollGuardResponse{}, err
	}
	if strings.TrimSpace(out.AgentID) == "" || strings.TrimSpace(out.AgentSecret) == "" {
		return EnrollGuardResponse{}, fmt.Errorf("risposta enrollment Guard incompleta")
	}
	return out, nil
}

func (c *Client) Register(ctx context.Context, endpoint string, req RegisterRequest) (RegisterResponse, error) {
	var out RegisterResponse
	if err := c.PostJSON(ctx, endpoint, req, &out); err != nil {
		return RegisterResponse{}, err
	}
	if strings.TrimSpace(out.DeviceToken) == "" || strings.TrimSpace(out.DeviceID) == "" {
		return RegisterResponse{}, fmt.Errorf("risposta enrollment incompleta")
	}
	return out, nil
}

func retryableStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500
}

// rateLimitDelay legge l'attesa chiesta dal server. (0, true) significa "il
// server ha parlato e l'istante e' gia' passato": riprova subito, che e'
// diverso da "nessuna indicazione" (false), dove vale il backoff locale.
func rateLimitDelay(header http.Header, now time.Time) (time.Duration, bool) {
	if header == nil {
		return 0, false
	}
	if raw := strings.TrimSpace(header.Get("Retry-After")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil {
			if secs < 0 {
				secs = 0
			}
			return time.Duration(secs) * time.Second, true
		}
		if when, err := http.ParseTime(raw); err == nil {
			d := when.Sub(now)
			if d < 0 {
				d = 0
			}
			return d, true
		}
	}
	if raw := strings.TrimSpace(header.Get("X-RateLimit-Reset")); raw != "" {
		if epoch, err := strconv.ParseInt(raw, 10, 64); err == nil {
			d := time.Unix(epoch, 0).Sub(now)
			if d < 0 {
				d = 0
			}
			return d, true
		}
		if when, err := http.ParseTime(raw); err == nil {
			d := when.Sub(now)
			if d < 0 {
				d = 0
			}
			return d, true
		}
	}
	return 0, false
}

// retryDelayFor decide quanto aspettare prima del prossimo tentativo: la
// richiesta del server se c'e', altrimenti il backoff esponenziale con jitter.
func (c *Client) retryDelayFor(attempt int, header http.Header, now time.Time) time.Duration {
	delay, fromServer := rateLimitDelay(header, now)
	if !fromServer {
		delay = c.retryDelay(attempt)
		if c.RetryJitter > 0 {
			spread := 1 + c.RetryJitter*(2*rand.Float64()-1)
			delay = time.Duration(float64(delay) * spread)
		}
	}
	if ceiling := c.MaxRetryDelay; ceiling > 0 && delay > ceiling {
		if c.Log != nil {
			c.clampOnce.Do(func() {
				c.Log.Warn("retry delay clamped to ceiling (server clock skew or absurd Retry-After)",
					"requested", delay.String(), "ceiling", ceiling.String())
			})
		}
		delay = ceiling
	}
	if delay < 0 {
		return 0
	}
	return delay
}

func (c *Client) retryDelay(attempt int) time.Duration {
	delay := c.RetryBaseDelay
	if delay <= 0 {
		delay = time.Second
	}
	for i := 1; i < attempt; i++ {
		delay *= 2
		if delay > 5*time.Second {
			return 5 * time.Second
		}
	}
	return delay
}

func wait(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
