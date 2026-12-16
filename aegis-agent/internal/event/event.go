package event

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const SchemaVersion = 2

const EventTypeMetricsReport = "METRICS_REPORT"

// EventTypeKernelModuleChange is the S3 host-level event. It is emitted by the
// agent's /proc/modules poll, not by a process collector, so it has no pid.
const EventTypeKernelModuleChange = "KERNEL_MODULE_CHANGE"

// ParentProcess is one link of the ancestor chain carried by a process event.
// ProcStartNS is the process start time and lets a consumer tell two processes
// with the same PID apart; 0 means the start time could not be read.
type ParentProcess struct {
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name,omitempty"`
	ProcessPath string `json:"process_path,omitempty"`
	ProcStartNS int64  `json:"proc_start_ns,omitempty"`
}

// Event is the canonical schema-v2 envelope. JSON names intentionally match
// the Brain's existing snake_case fields; the Brain also accepts camelCase
// aliases for legacy agents.
type Event struct {
	AgentID      string    `json:"agent_id"`
	Timestamp    time.Time `json:"timestamp"`
	EventType    string    `json:"event_type"`
	Hostname     string    `json:"hostname,omitempty"`
	IPAddress    string    `json:"ip_address,omitempty"`
	OS           string    `json:"os,omitempty"`
	AgentVersion string    `json:"agent_version,omitempty"`

	PID               int    `json:"pid,omitempty"`
	ParentPID         int    `json:"parent_pid,omitempty"`
	ParentProcessName string `json:"parent_process_name,omitempty"`
	ProcessName       string `json:"process_name,omitempty"`
	ProcessPath       string `json:"process_path,omitempty"`
	User              string `json:"user,omitempty"`
	FileHash          string `json:"file_hash,omitempty"`
	ThreadCount       int    `json:"thread_count,omitempty"`

	CPUUsage        float64 `json:"cpu_usage,omitempty"`
	RAMUsage        float64 `json:"ram_usage,omitempty"`
	DiskFree        int64   `json:"disk_free,omitempty"`
	DiskTotal       int64   `json:"disk_total,omitempty"`
	NetworkSent     int64   `json:"network_sent,omitempty"`
	NetworkReceived int64   `json:"network_received,omitempty"`

	Processes    []map[string]any `json:"processes,omitempty"`
	Users        []map[string]any `json:"users,omitempty"`
	NetworkFlows []map[string]any `json:"network_flows,omitempty"`

	CommandLine    string          `json:"command_line,omitempty"`
	CommandLineRaw string          `json:"command_line_raw,omitempty"`
	ParentChain    []ParentProcess `json:"parent_chain,omitempty"`
	BehavioralTags []string        `json:"behavioral_tags,omitempty"`
	Anomalies      []any           `json:"anomalies,omitempty"`
	Capabilities   any             `json:"capabilities,omitempty"`

	EventID        string `json:"event_id,omitempty"`
	SchemaVersion  int    `json:"schema_version,omitempty"`
	BootID         string `json:"boot_id,omitempty"`
	Seq            *int64 `json:"seq,omitempty"`
	TsMonotonicNS  *int64 `json:"ts_monotonic_ns,omitempty"`
	TsWallNS       *int64 `json:"ts_wall_ns,omitempty"`
	ProcStartNS    *int64 `json:"proc_start_ns,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	IntegrityLevel string `json:"integrity_level,omitempty"`
	Signature      string `json:"signature,omitempty"`
	Publisher      string `json:"publisher,omitempty"`
	Proto          string `json:"proto,omitempty"`
	Direction      string `json:"direction,omitempty"`
	ContainerID    string `json:"container_id,omitempty"`
	Cgroup         string `json:"cgroup,omitempty"`
	NetNamespace   string `json:"net_namespace,omitempty"`
	Provenance     string `json:"provenance,omitempty"`
	Quality        string `json:"quality,omitempty"`
	Sampling       string `json:"sampling,omitempty"`
	DropReason     string `json:"drop_reason,omitempty"`

	// NETWORK_FLOW fields (WS-R R1). The kind is produced by WS-R in Wave 1;
	// these fields are frozen with it so the timeline and the rule engine are
	// built once. All optional except the 5-tuple, which the producer always
	// fills: no field is required that an OS cannot supply.
	FlowID        string `json:"flow_id,omitempty"`
	SrcIP         string `json:"src_ip,omitempty"`
	SrcPort       int    `json:"src_port,omitempty"`
	DstIP         string `json:"dst_ip,omitempty"`
	DstPort       int    `json:"dst_port,omitempty"`
	FlowProto     string `json:"flow_proto,omitempty"`
	FlowState     string `json:"flow_state,omitempty"`
	FlowBytes     int64  `json:"flow_bytes,omitempty"`
	FlowPackets   int64  `json:"flow_packets,omitempty"`
	OwnerProcess  string `json:"owner_process,omitempty"`
	DNSQname      string `json:"dns_qname,omitempty"`
	FlowSensor    string `json:"flow_sensor,omitempty"`
	FlowExporter  string `json:"flow_exporter,omitempty"`
	FlowTruncated bool   `json:"flow_truncated,omitempty"`

	// DECOY_ACCESS fields (S7). The kind is reserved in the Wave 1 window so the
	// timeline is built once; no collector in this stream emits it. WS-H fills
	// these in Wave 2. AccessMechanism is a closed set including "none", so a
	// host that cannot see reads says so instead of looking healthy.
	CanaryID        string `json:"canary_id,omitempty"`
	DecoyPath       string `json:"decoy_path,omitempty"`
	AccessMechanism string `json:"access_mechanism,omitempty"`
	AccessProcess   string `json:"access_process,omitempty"`

	// KERNEL_MODULE_CHANGE fields (S3). A module diff is a host observation:
	// /proc/modules has no loader PID, so the event deliberately carries no
	// pid. ModuleAction is a closed set (added|removed); ModuleLoadPath is
	// empty when Linux does not expose where the module was loaded from, and
	// ModuleCount is the size of the snapshot after the change.
	ModuleName     string `json:"module_name,omitempty"`
	ModuleAction   string `json:"module_action,omitempty"`
	ModuleLoadPath string `json:"module_load_path,omitempty"`
	ModuleCount    int    `json:"module_count,omitempty"`
}

func (e Event) Validate() error {
	if strings.TrimSpace(e.AgentID) == "" {
		return fmt.Errorf("agent_id mancante")
	}
	if strings.TrimSpace(e.EventType) == "" {
		return fmt.Errorf("event_type mancante")
	}
	if e.Timestamp.IsZero() {
		return fmt.Errorf("timestamp mancante")
	}
	if e.SchemaVersion != 0 && e.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version: %d", e.SchemaVersion)
	}
	if e.Seq != nil && *e.Seq < 0 {
		return fmt.Errorf("seq negativa")
	}
	return nil
}

// DecodeStrict decodes an event envelope and rejects any top-level field that is
// not in the frozen contract. It is the enforcement point for the schema freeze:
// a producer that invents a field fails here instead of having it silently
// dropped by every consumer downstream.
//
// It is exported so the Brain-side ingest and the contract tests can use the
// same rule rather than each writing their own validator that disagrees.
func DecodeStrict(data []byte, out *Event) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}

// NewID returns a UUIDv4-shaped identifier without an external dependency.
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generazione event_id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	), nil
}
