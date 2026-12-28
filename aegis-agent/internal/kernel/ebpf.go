package kernel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

var validEventTypes = map[string]bool{
	"PROCESS_CREATED":        true,
	"PROCESS_EXITED":         true,
	"CONNECTION_ESTABLISHED": true,
}

var v2Strings = []string{
	"boot_id", "proto", "direction", "container_id",
	"cgroup", "provenance", "quality", "sampling", "signature", "publisher",
}

// v2StringAliases maps raw collector keys to the canonical names documented
// in EVENT_SCHEMA_V2. A report uses only the canonical names; the canonical
// spelling is also accepted as input so a newer producer is not dropped.
var v2StringAliases = []struct{ source, target string }{
	{"session", "session_id"},
	{"integrity", "integrity_level"},
	{"namespace", "net_namespace"},
}

var v2Ints = []string{"seq", "ts_wall_ns", "proc_start_ns"}

func ParseLine(line string) (map[string]any, error) {
	if strings.TrimSpace(line) == "" {
		return nil, fmt.Errorf("riga vuota")
	}
	var event map[string]any
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&event); err != nil {
		return nil, err
	}
	eventType := toString(event["event_type"])
	if event == nil || !validEventTypes[eventType] {
		return nil, fmt.Errorf("invalid event_type")
	}
	pid, ok := toInt(event["pid"])
	if !ok || pid < 1 {
		return nil, fmt.Errorf("invalid pid")
	}
	if eventType == "CONNECTION_ESTABLISHED" && !strings.Contains(toString(event["remote"]), ":") {
		return nil, fmt.Errorf("missing remote")
	}
	return event, nil
}

func EventToReport(event map[string]any, deviceID, hostname, localIP, agentVersion, defaultProvenance string) map[string]any {
	eventType := toString(event["event_type"])
	provenance := toString(event["provenance"])
	if provenance == "" {
		if defaultProvenance == "" {
			defaultProvenance = "ebpf-full"
		}
		provenance = defaultProvenance
	}
	timestamp := time.Now().UTC()
	if wall, ok := toInt64(event["ts_wall_ns"]); ok && wall > 0 {
		// Keep the event time when the producer supplied it; fall back to the
		// report time only for producers that emit a boot-relative timestamp.
		timestamp = time.Unix(0, wall).UTC()
	}
	report := map[string]any{
		"agent_id":       deviceID,
		"timestamp":      timestamp.Format(time.RFC3339Nano),
		"event_type":     eventType,
		"event_id":       StableEventID(event, deviceID),
		"schema_version": intOr(event["schema_version"], 2),
		"pid":            intOr(event["pid"], 0),
		"process_name":   toString(event["comm"]),
		"hostname":       hostname,
		"ip_address":     localIP,
		"agent_version":  agentVersion,
		"provenance":     provenance,
	}
	if report["process_name"] == "" {
		report["process_name"] = "unknown"
	}
	if eventType == "CONNECTION_ESTABLISHED" {
		remote := toString(event["remote"])
		if remote != "" {
			report["network_connections"] = []map[string]any{{"remote": remote, "state": "ESTABLISHED"}}
		}
	} else {
		if ppid := intOr(event["ppid"], 0); ppid > 0 {
			report["parent_pid"] = ppid
		}
		if path := toString(event["filename"]); path != "" {
			report["process_path"] = path
		}
	}
	if ts, ok := toInt64(event["ts_ns"]); ok && ts >= 0 {
		report["ts_monotonic_ns"] = ts
	}
	for _, key := range v2Strings {
		if value, ok := event[key].(string); ok && value != "" {
			report[key] = value
		}
	}
	for _, alias := range v2StringAliases {
		value := toString(event[alias.target])
		if value == "" {
			value = toString(event[alias.source])
		}
		if value != "" {
			report[alias.target] = value
		}
	}
	for _, key := range v2Ints {
		if value, ok := toInt64(event[key]); ok && value >= 0 {
			report[key] = value
		}
	}
	if report["process_name"] == "unknown" {
		if quality, _ := report["quality"].(string); quality == "" {
			report["quality"] = "degraded:missing-comm"
		} else if !strings.Contains(quality, "missing-comm") {
			report["quality"] = quality + "+missing-comm"
		}
	}
	return report
}

func StableEventID(event map[string]any, deviceID string) string {
	if id := toString(event["event_id"]); id != "" {
		return id
	}
	values := []string{
		deviceID,
		toString(event["boot_id"]),
		valueString(event["seq"]),
		valueString(event["pid"]),
		valueString(event["ppid"]),
		toString(event["comm"]),
		toString(event["filename"]),
		toString(event["event_type"]),
		valueString(event["ts_ns"]),
		valueString(event["proc_start_ns"]),
	}
	sum := sha256.Sum256([]byte(strings.Join(values, "|")))
	return hex.EncodeToString(sum[:])[:32]
}

func CollectorCommand(path, objectPath string, excludePID int) []string {
	args := []string{path}
	if objectPath != "" {
		args = append(args, "--obj", objectPath)
	}
	args = append(args, "--exclude-pid", strconv.Itoa(excludePID))
	return args
}

type Batcher struct {
	MaxN     int
	MaxAge   time.Duration
	MaxItems int
	items    []map[string]any
	first    time.Time
	Received int
	Drained  int
	Dropped  int
}

func NewBatcher(maxN int, maxAge time.Duration, maxItems int) *Batcher {
	if maxN <= 0 {
		maxN = 25
	}
	if maxAge <= 0 {
		maxAge = 2 * time.Second
	}
	if maxItems <= 0 {
		maxItems = 2000
	}
	return &Batcher{MaxN: maxN, MaxAge: maxAge, MaxItems: maxItems}
}

func (b *Batcher) Add(item map[string]any, now time.Time) bool {
	if b.first.IsZero() {
		b.first = now
	}
	b.items = append(b.items, item)
	b.Received++
	for len(b.items) > b.MaxItems {
		b.items = b.items[1:]
		b.Dropped++
	}
	return b.Due(now)
}

func (b *Batcher) Due(now time.Time) bool {
	if len(b.items) == 0 {
		return false
	}
	if len(b.items) >= b.MaxN {
		return true
	}
	if b.first.IsZero() {
		return false
	}
	return now.Sub(b.first) >= b.MaxAge
}

func (b *Batcher) Drain() []map[string]any {
	out := b.items
	b.items = nil
	b.first = time.Time{}
	b.Drained += len(out)
	return out
}

func (b *Batcher) Len() int { return len(b.items) }

func (b *Batcher) Stats() map[string]int {
	return map[string]int{"received": b.Received, "drained": b.Drained, "dropped": b.Dropped, "buffered": len(b.items)}
}

type SeenCache struct {
	Window     time.Duration
	MaxKeys    int
	seen       map[string]time.Time
	Duplicates int
}

func NewSeenCache(window time.Duration, maxKeys int) *SeenCache {
	if window <= 0 {
		window = 5 * time.Second
	}
	if maxKeys <= 0 {
		maxKeys = 10000
	}
	return &SeenCache{Window: window, MaxKeys: maxKeys, seen: make(map[string]time.Time)}
}

func (s *SeenCache) Check(event map[string]any, now time.Time) bool {
	if event == nil {
		return false
	}
	key := dedupKey(event)
	if key == "" {
		return false
	}
	if last, ok := s.seen[key]; ok && now.Sub(last) < s.Window {
		s.Duplicates++
		return true
	}
	if s.MaxKeys > 0 && len(s.seen) >= s.MaxKeys {
		for k, timestamp := range s.seen {
			if now.Sub(timestamp) >= s.Window {
				delete(s.seen, k)
			}
		}
		for len(s.seen) >= s.MaxKeys {
			for k := range s.seen {
				delete(s.seen, k)
				break
			}
		}
	}
	s.seen[key] = now
	return false
}

func dedupKey(event map[string]any) string {
	if id := toString(event["event_id"]); id != "" {
		return id + "|" + toString(event["boot_id"]) + "|" + toString(event["event_type"])
	}
	if start := valueString(event["proc_start_ns"]); start != "" {
		return start + "|" + toString(event["boot_id"]) + "|" + toString(event["event_type"])
	}
	if ts := valueString(event["ts_ns"]); ts != "" {
		return ts + "|" + toString(event["boot_id"]) + "|" + toString(event["event_type"])
	}
	pid, ok := toInt(event["pid"])
	if !ok || pid < 1 {
		return ""
	}
	ppid, _ := toInt(event["ppid"])
	return fmt.Sprintf("%d|%d|%s|%s", pid, ppid, toString(event["comm"]), toString(event["event_type"]))
}

func toString(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}

func valueString(value any) string {
	if value == nil {
		return ""
	}
	if number, ok := toInt(value); ok {
		return strconv.Itoa(number)
	}
	return fmt.Sprint(value)
}

func toInt64(value any) (int64, bool) {
	switch number := value.(type) {
	case int:
		return int64(number), true
	case int64:
		return number, true
	case float64:
		return int64(number), true
	case json.Number:
		parsed, err := number.Int64()
		return parsed, err == nil
	case string:
		parsed, err := strconv.ParseInt(number, 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func toInt(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, true
	case int64:
		return int(number), true
	case float64:
		return int(number), true
	case json.Number:
		parsed, err := number.Int64()
		return int(parsed), err == nil
	case string:
		parsed, err := strconv.Atoi(number)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func intOr(value any, fallback int) int {
	if parsed, ok := toInt(value); ok {
		return parsed
	}
	return fallback
}

func ExcludeSelfCommand(path, objectPath string) []string {
	return CollectorCommand(path, objectPath, os.Getpid())
}
