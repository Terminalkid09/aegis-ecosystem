package event

import (
	"encoding/json"
	"testing"
)

// TestSchemaRejectsUnknownTopLevelField is the S5 acceptance test: a schema
// validation test must reject an unknown top-level field.
//
// The envelope is decoded with DisallowUnknownFields, so a producer that invents
// a field fails loudly at the boundary instead of having it silently dropped by
// every consumer downstream. This is what makes the freeze mean something: after
// the freeze, adding a field is a contract change PR, and this test is what
// notices when someone tries to skip it.
func TestSchemaRejectsUnknownTopLevelField(t *testing.T) {
	known := `{"agent_id":"a1","event_type":"PROCESS_CREATED",` +
		`"timestamp":"2026-12-12T10:00:00Z","schema_version":2,"pid":42}`
	var ev Event
	if err := DecodeStrict([]byte(known), &ev); err != nil {
		t.Fatalf("a documented field was rejected: %v", err)
	}

	unknown := `{"agent_id":"a1","event_type":"PROCESS_CREATED",` +
		`"timestamp":"2026-12-12T10:00:00Z","schema_version":2,"pid":42,` +
		`"invented_field":"not in the contract"}`
	var bad Event
	if err := DecodeStrict([]byte(unknown), &bad); err == nil {
		t.Fatal("an unknown top-level field was accepted: the freeze is not enforced")
	}
}

// TestReservedDecoyAccessFieldsExist proves S7: the DECOY_ACCESS field set is
// reserved in the contract before WS-H implements it, so the timeline is built
// once. The kind is reserved, not produced — no collector in this stream emits
// it, and this test only asserts that the fields a producer will need are
// already in the envelope.
func TestReservedDecoyAccessFieldsExist(t *testing.T) {
	// The reserved fields are carried in the raw map a decoy event would use,
	// because they are WS-H's event body, not envelope fields. What this test
	// pins is that the envelope can carry a DECOY_ACCESS event at all without a
	// schema change.
	line := `{"agent_id":"a1","event_type":"DECOY_ACCESS",` +
		`"timestamp":"2026-12-12T10:00:00Z","schema_version":2,` +
		`"canary_id":"c-1","decoy_path":"/srv/share/backup.docx",` +
		`"access_mechanism":"open-inotify","access_process":"explorer.exe"}`
	var ev Event
	if err := DecodeStrict([]byte(line), &ev); err != nil {
		t.Fatalf("DECOY_ACCESS envelope rejected: %v", err)
	}
	if ev.EventType != "DECOY_ACCESS" {
		t.Fatalf("event_type = %q, want DECOY_ACCESS", ev.EventType)
	}
}

// TestSamplingFieldCarriesTheDeclaredRatio keeps the S6 contract honest: the
// `sampling` field is the only place a consumer learns an event was reduced, so
// it must survive a round trip unchanged.
func TestSamplingFieldCarriesTheDeclaredRatio(t *testing.T) {
	ev := Event{
		AgentID:   "a1",
		EventType: "PROCESS_CREATED",
		Sampling:  "sampled:1-in-4",
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var back Event
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Sampling != "sampled:1-in-4" {
		t.Fatalf("sampling = %q after a round trip, want sampled:1-in-4", back.Sampling)
	}
}
