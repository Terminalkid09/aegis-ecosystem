package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func clearAgentEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"AEGIS_AGENT_HOME", "AEGIS_AGENT_PROFILE", "AEGIS_AGENT_MODE", "AEGIS_AGENT_VERSION",
		"AEGIS_CA_BUNDLE", "AEGIS_ENROLL_KEY", "AEGIS_ENROLL_TOKEN_FILE",
		"AEGIS_SECRET_FILE", "AEGIS_BRAIN_URL", "AEGIS_GATEWAY_URL", "AEGIS_IDENTITY_DIR",
		"AEGIS_CONFIG", "AEGIS_IDENTITY_DIR", "AEGIS_TOKEN_FILE",
		"AEGIS_DEVICE_NAME", "AEGIS_SERVER_URL", "AEGIS_REGISTER_URL",
		"AEGIS_UPDATE_URL", "AEGIS_HEARTBEAT_URL", "AEGIS_VERSION",
		"AEGIS_EBPF", "AEGIS_AUDITD",
		"AEGIS_ETW_PATH", "AEGIS_ETW_ENABLED", "AEGIS_ETW_ALLOW_UNSIGNED", "AEGIS_ETW_SHA256",
		"AEGIS_RESOLVER_LOG", "AEGIS_FLOW_OPEN_EMIT_SECONDS", "AEGIS_FLOW_UPDATE_SECONDS",
		"AEGIS_CAPTURE_CONTINUOUS", "AEGIS_CAPTURE_IFACE", "AEGIS_CAPTURE_SEGMENT_SECONDS",
		"AEGIS_CAPTURE_SEGMENT_MB", "AEGIS_CAPTURE_TOTAL_MB", "AEGIS_CAPTURE_KEEP_SEGMENTS",
	} {
		t.Setenv(key, "")
	}
}

func TestLoadLegacyConfigAndDeriveURLs(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	configPath := filepath.Join(home, "config.json")
	data := `{
	  "device_name": "legacy-node",
	  "register_url": "https://aegis.local/api/v1/register",
	  "update_url": "https://aegis.local/api/v1/update",
	  "heartbeat_url": "https://aegis.local/api/v1/heartbeat",
	  "heartbeat_interval": 10,
	  "telemetry_interval": 15,
	  "retry_max_attempts": 3,
	  "retry_base_delay": 2
	}`
	if err := os.WriteFile(configPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Profile != ProfileSensor {
		t.Fatalf("profilo = %q", cfg.Profile)
	}
	if cfg.DeviceName != "legacy-node" {
		t.Fatalf("device_name = %q", cfg.DeviceName)
	}
	if cfg.HeartbeatInterval != 10*time.Second || cfg.TelemetryInterval != 15*time.Second {
		t.Fatalf("intervalli = %s/%s", cfg.HeartbeatInterval, cfg.TelemetryInterval)
	}
	if cfg.RetryMaxAttempts != 3 || cfg.RetryBaseDelay != 2*time.Second {
		t.Fatalf("retry = %d/%s", cfg.RetryMaxAttempts, cfg.RetryBaseDelay)
	}
	if cfg.ServerURL != "https://aegis.local" {
		t.Fatalf("server_url = %q", cfg.ServerURL)
	}
	if cfg.CommandsURL != "https://aegis.local/api/v1/telemetry/commands" {
		t.Fatalf("commands = %q", cfg.CommandsURL)
	}
	if cfg.AckURL != "https://aegis.local/api/v1/telemetry/commands/ack" {
		t.Fatalf("ack = %q", cfg.AckURL)
	}
	if cfg.ReportURL != "https://aegis.local/api/v1/telemetry/report" {
		t.Fatalf("report = %q", cfg.ReportURL)
	}
	if cfg.RegisterURL != "https://aegis.local/api/v1/register" {
		t.Fatalf("register = %q", cfg.RegisterURL)
	}
	if cfg.TokenFile != filepath.Join(home, "token.json") {
		t.Fatalf("token file = %q", cfg.TokenFile)
	}
	if err := cfg.ValidateNetwork(); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultETWPathMatchesAgentBinaryDirectory(t *testing.T) {
	clearAgentEnv(t)
	cfg, err := Load(Options{AgentHome: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(filepath.Dir(exe), "aegis-etw.exe")
	if cfg.ETWPath != want {
		t.Fatalf("ETWPath = %q, want %q", cfg.ETWPath, want)
	}
}

func TestEnvironmentOverridesHeartbeatAndDerivesOrigin(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	t.Setenv("AEGIS_HEARTBEAT_URL", "https://other.example/api/v1/heartbeat")
	t.Setenv("AEGIS_DEVICE_NAME", "env-node")

	cfg, err := Load(Options{AgentHome: home})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DeviceName != "env-node" {
		t.Fatalf("device_name = %q", cfg.DeviceName)
	}
	if cfg.ServerURL != "https://other.example" {
		t.Fatalf("server_url = %q", cfg.ServerURL)
	}
	if cfg.RegisterURL != "https://other.example/api/v1/register" {
		t.Fatalf("register = %q", cfg.RegisterURL)
	}
	if cfg.CommandsURL != "https://other.example/api/v1/telemetry/commands" {
		t.Fatalf("commands = %q", cfg.CommandsURL)
	}
}

func TestLoadGuardSecretResolvesEndpointWithoutLegacySensorConfig(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	secret := `{"agent_id":"guard-1","agent_secret":"secret","server_url":"https://aegis.local/api/v1"}`
	if err := os.WriteFile(filepath.Join(home, "secret.json"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(Options{AgentHome: home, Profile: "endpoint"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentType() != "unified" {
		t.Fatalf("agent type = %q", cfg.AgentType())
	}
	if cfg.GuardEnrollURL != "https://aegis.local/api/v1/enroll/enroll" {
		t.Fatalf("guard enroll = %q", cfg.GuardEnrollURL)
	}
	if cfg.ReportURL != "https://aegis.local/api/v1/telemetry/report" {
		t.Fatalf("guard report = %q", cfg.ReportURL)
	}
	if cfg.GuardCommandsURL != "https://aegis.local/api/v1/telemetry/commands" {
		t.Fatalf("guard commands = %q", cfg.GuardCommandsURL)
	}
	if cfg.AckURL != "https://aegis.local/api/v1/telemetry/commands/ack" {
		t.Fatalf("guard ack = %q", cfg.AckURL)
	}
	if err := cfg.ValidateNetwork(); err != nil {
		t.Fatalf("validazione Guard: %v", err)
	}
}

func TestLoadGuardBrainEnv(t *testing.T) {
	clearAgentEnv(t)
	t.Setenv("AEGIS_BRAIN_URL", "https://brain.example/api/v1")
	cfg, err := Load(Options{AgentHome: t.TempDir(), Profile: "endpoint"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ReportURL != "https://brain.example/api/v1/telemetry/report" {
		t.Fatalf("report = %q", cfg.ReportURL)
	}
	if cfg.GuardCommandsURL != "https://brain.example/api/v1/telemetry/commands" {
		t.Fatalf("commands = %q", cfg.GuardCommandsURL)
	}
	if err := cfg.ValidateNetwork(); err != nil {
		t.Fatalf("validazione Guard: %v", err)
	}
}

func TestUnifiedProfileUsesOneIdentityAndGuardEndpoints(t *testing.T) {
	clearAgentEnv(t)
	t.Setenv("AEGIS_BRAIN_URL", "https://brain.example/api/v1")
	cfg, err := Load(Options{AgentHome: t.TempDir(), Profile: "unified"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentType() != "unified" {
		t.Fatalf("agent type = %q", cfg.AgentType())
	}
	if cfg.Mode != ModeFull || !cfg.SensorEnabled() || !cfg.EndpointEnabled() {
		t.Fatalf("modalità full = %q sensor=%t endpoint=%t", cfg.Mode, cfg.SensorEnabled(), cfg.EndpointEnabled())
	}
	if cfg.GuardEnrollURL != "https://brain.example/api/v1/enroll/enroll" {
		t.Fatalf("guard enroll = %q", cfg.GuardEnrollURL)
	}
	if cfg.ScanResultURL != "https://brain.example/api/v1/discovery/agent-scan-result" {
		t.Fatalf("scan result = %q", cfg.ScanResultURL)
	}
	if err := cfg.ValidateNetwork(); err != nil {
		t.Fatalf("validazione unified: %v", err)
	}
}

func TestUnifiedModesKeepOneAgentType(t *testing.T) {
	clearAgentEnv(t)
	t.Setenv("AEGIS_BRAIN_URL", "https://brain.example/api/v1")
	for _, tc := range []struct {
		mode     string
		sensor   bool
		endpoint bool
	}{
		{"full", true, true},
		{"sensor", true, false},
		{"endpoint", false, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cfg, err := Load(Options{AgentHome: t.TempDir(), Profile: "unified", Mode: tc.mode})
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AgentType() != "unified" {
				t.Fatalf("agent type = %q", cfg.AgentType())
			}
			if cfg.SensorEnabled() != tc.sensor || cfg.EndpointEnabled() != tc.endpoint {
				t.Fatalf("mode %s: sensor=%t endpoint=%t", tc.mode, cfg.SensorEnabled(), cfg.EndpointEnabled())
			}
		})
	}
}

func TestUnifiedModePrecedence(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	path := filepath.Join(home, "config.json")
	if err := os.WriteFile(path, []byte(`{"mode":"endpoint"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(Options{AgentHome: home, Profile: "unified", Mode: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeFull {
		t.Fatalf("CLI mode = %q, want full", cfg.Mode)
	}

	t.Setenv("AEGIS_AGENT_MODE", "sensor")
	cfg, err = Load(Options{AgentHome: home, Profile: "unified"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeSensor {
		t.Fatalf("env mode = %q, want sensor", cfg.Mode)
	}

	cfg, err = Load(Options{AgentHome: t.TempDir(), Profile: "unified"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeSensor {
		t.Fatalf("env without file = %q, want sensor", cfg.Mode)
	}

	t.Setenv("AEGIS_AGENT_MODE", "invalid")
	if _, err := Load(Options{AgentHome: t.TempDir(), Profile: "unified"}); err == nil {
		t.Fatal("invalid env mode accepted")
	}
}

func TestNonUnifiedProfileRejectsExplicitMode(t *testing.T) {
	clearAgentEnv(t)
	if _, err := Load(Options{AgentHome: t.TempDir(), Profile: "sensor", Mode: "endpoint"}); err == nil {
		t.Fatal("sensor profile accepted endpoint mode")
	}
}

func TestInvalidUnifiedMode(t *testing.T) {
	clearAgentEnv(t)
	_, err := Load(Options{AgentHome: t.TempDir(), Profile: "unified", Mode: "everything"})
	if err == nil {
		t.Fatal("modalità unified invalida accettata")
	}
}

func TestInvalidProfile(t *testing.T) {
	clearAgentEnv(t)
	_, err := Load(Options{AgentHome: t.TempDir(), Profile: "invalid"})
	if err == nil {
		t.Fatal("profilo invalido accettato")
	}
}

func TestReadEnrollTokenPrefersFile(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	path := filepath.Join(home, "enroll.token")
	if err := os.WriteFile(path, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{EnrollTokenFile: path, EnrollKey: "env-token"}
	token, err := cfg.ReadEnrollToken()
	if err != nil {
		t.Fatal(err)
	}
	if token != "file-token" {
		t.Fatalf("token = %q", token)
	}
}

func TestGuardURLsAcceptOriginAndAPIBase(t *testing.T) {
	cases := []struct {
		name   string
		server string
		want   string
	}{
		{"origin", "https://aegis.local", "https://aegis.local/api/v1/enroll/enroll"},
		{"origin with trailing slash", "https://aegis.local/", "https://aegis.local/api/v1/enroll/enroll"},
		{"deployment manager API base", "https://soc.example.com/api/v1", "https://soc.example.com/api/v1/enroll/enroll"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{ServerURL: tc.server}
			cfg.deriveGuardURLs()
			if cfg.GuardEnrollURL != tc.want {
				t.Fatalf("GuardEnrollURL = %q, want %q", cfg.GuardEnrollURL, tc.want)
			}
			wantCommands := strings.TrimSuffix(tc.want, "/enroll/enroll") + "/telemetry/commands"
			if cfg.GuardCommandsURL != wantCommands {
				t.Fatalf("GuardCommandsURL = %q, want %q", cfg.GuardCommandsURL, wantCommands)
			}
		})
	}
}

func TestLoadResolverLogDefaultsAndOverrides(t *testing.T) {
	clearAgentEnv(t)
	if got := defaultResolverLogForOS("linux"); got != "/var/log/dnsmasq.log" {
		t.Fatalf("linux resolver log default = %q", got)
	}
	if got := defaultResolverLogForOS("windows"); got != "" {
		t.Fatalf("windows resolver log default = %q, want empty", got)
	}
	if got := defaultResolverLogForOS("darwin"); got != "" {
		t.Fatalf("darwin resolver log default = %q, want empty", got)
	}

	home := t.TempDir()
	cfg, err := Load(Options{AgentHome: home})
	if err != nil {
		t.Fatal(err)
	}
	if want := defaultResolverLogForOS(runtime.GOOS); cfg.ResolverLog != want {
		t.Fatalf("default ResolverLog = %q, want %q", cfg.ResolverLog, want)
	}

	configPath := filepath.Join(home, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"resolver_log":"/tmp/router-dns.log"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ResolverLog != "/tmp/router-dns.log" {
		t.Fatalf("file ResolverLog = %q", cfg.ResolverLog)
	}

	t.Setenv("AEGIS_RESOLVER_LOG", " /tmp/env-dns.log ")
	cfg, err = Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ResolverLog != "/tmp/env-dns.log" {
		t.Fatalf("env ResolverLog = %q", cfg.ResolverLog)
	}

	t.Setenv("AEGIS_RESOLVER_LOG", "off")
	cfg, err = Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ResolverLog != "off" {
		t.Fatalf("disabled ResolverLog = %q, want off", cfg.ResolverLog)
	}
}

func TestLoadFlowRealtimeConfigDefaultsAndOverrides(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	cfg, err := Load(Options{AgentHome: home})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowOpenEmitAfter != 5*time.Second || cfg.FlowUpdateInterval != 30*time.Second {
		t.Fatalf("realtime defaults = %v/%v, want 5s/30s", cfg.FlowOpenEmitAfter, cfg.FlowUpdateInterval)
	}
	configPath := filepath.Join(home, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"flow_open_emit_seconds":7,"flow_update_seconds":11}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowOpenEmitAfter != 7*time.Second || cfg.FlowUpdateInterval != 11*time.Second {
		t.Fatalf("file realtime = %v/%v, want 7s/11s", cfg.FlowOpenEmitAfter, cfg.FlowUpdateInterval)
	}
	t.Setenv("AEGIS_FLOW_OPEN_EMIT_SECONDS", "2")
	t.Setenv("AEGIS_FLOW_UPDATE_SECONDS", "4")
	cfg, err = Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowOpenEmitAfter != 2*time.Second || cfg.FlowUpdateInterval != 4*time.Second {
		t.Fatalf("env realtime = %v/%v, want 2s/4s", cfg.FlowOpenEmitAfter, cfg.FlowUpdateInterval)
	}
	t.Setenv("AEGIS_FLOW_OPEN_EMIT_SECONDS", "-1")
	t.Setenv("AEGIS_FLOW_UPDATE_SECONDS", "0")
	cfg, err = Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowOpenEmitAfter >= 0 || cfg.FlowUpdateInterval != 0 {
		t.Fatalf("disabled realtime = %v/%v, want negative/0", cfg.FlowOpenEmitAfter, cfg.FlowUpdateInterval)
	}
}

func TestLoadCaptureContinuousDefaultsAndOverrides(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	cfg, err := Load(Options{AgentHome: home})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CaptureContinuous || cfg.CaptureSegmentDuration != 60*time.Second ||
		cfg.CaptureSegmentBytes != 16<<20 || cfg.CaptureMaxBytes != 128<<20 ||
		cfg.CaptureKeepSegments != 8 {
		t.Fatalf("capture defaults = %+v", cfg)
	}
	configPath := filepath.Join(home, "config.json")
	data := `{"capture_continuous":true,"capture_iface":"eth0","capture_segment_seconds":30,"capture_segment_mb":4,"capture_total_mb":12,"capture_keep_segments":3}`
	if err := os.WriteFile(configPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.CaptureContinuous || cfg.CaptureIface != "eth0" || cfg.CaptureSegmentDuration != 30*time.Second ||
		cfg.CaptureSegmentBytes != 4<<20 || cfg.CaptureMaxBytes != 12<<20 || cfg.CaptureKeepSegments != 3 {
		t.Fatalf("file capture config = %+v", cfg)
	}
	t.Setenv("AEGIS_CAPTURE_CONTINUOUS", "true")
	t.Setenv("AEGIS_CAPTURE_IFACE", "lo")
	t.Setenv("AEGIS_CAPTURE_SEGMENT_SECONDS", "2")
	t.Setenv("AEGIS_CAPTURE_SEGMENT_MB", "1")
	t.Setenv("AEGIS_CAPTURE_TOTAL_MB", "2")
	t.Setenv("AEGIS_CAPTURE_KEEP_SEGMENTS", "2")
	cfg, err = Load(Options{AgentHome: home, ConfigFile: configPath})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.CaptureContinuous || cfg.CaptureIface != "lo" || cfg.CaptureSegmentDuration != 2*time.Second ||
		cfg.CaptureSegmentBytes != 1<<20 || cfg.CaptureMaxBytes != 2<<20 || cfg.CaptureKeepSegments != 2 {
		t.Fatalf("env capture config = %+v", cfg)
	}
}
