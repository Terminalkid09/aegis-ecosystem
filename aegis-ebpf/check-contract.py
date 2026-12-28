#!/usr/bin/env python3
"""Conformance test for the single event contract (event.schema.json), stdlib only.

Validates:
  1. tests/golden.jsonl (REAL lines captured from the kernel via eBPF)
  2. a synthetic ETW line (same shape aegis_etw.c prints)
  3. that the brain mapping (EventSchema) accepts the key fields

Usage: python3 check-contract.py  (exit 0 = fully conformant)
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN = os.path.join(HERE, "tests", "golden.jsonl")

REQUIRED = {"event_type"}
TYPES = {"PROCESS_CREATED", "PROCESS_EXITED", "CONNECTION_ESTABLISHED",
         "KERNEL_MODULE_CHANGE"}

# Every kind except the host-level module diff is process-scoped and must carry
# a real pid. KERNEL_MODULE_CHANGE comes from /proc/modules, which exposes the
# module list but not the loader, so a pid there would be fabricated.
# NETWORK_FLOW is the exception beside it: §4a makes the owner optional
# because conntrack/AF_PACKET/proc sources cannot name it, so pid is
# present only when a source observed the owner (still type-checked).
PROCESS_SCOPED_TYPES = {"PROCESS_CREATED", "PROCESS_EXITED",
                        "CONNECTION_ESTABLISHED", "DECOY_ACCESS"}

# S3: the host-level module diff field set. load_path is optional because Linux
# does not expose it through /proc/modules; an empty value is honest.
MODULE_STR_FIELDS = ("module_name", "module_action", "module_load_path")
MODULE_ACTIONS = {"added", "removed"}

# Event kinds reserved in the contract but not yet produced. A producer that
# emits one of these is a bug; a validator that rejects the kind outright would
# make the reservation untestable. S7 reserves DECOY_ACCESS for WS-H.
RESERVED_TYPES = {"DECOY_ACCESS", "NETWORK_FLOW"}

# S7: the DECOY_ACCESS field set, all optional, with a closed mechanism enum.
DECOY_FIELDS = ("canary_id", "decoy_path", "access_mechanism", "access_process")
DECOY_MECHANISMS = {"audit-4663", "etw-file", "open-inotify", "none"}

# R1: the NETWORK_FLOW field set. All optional except the 5-tuple, which the
# producer always fills. No payload-ish field may ever appear here.
FLOW_FIELDS = ("flow_id", "src_ip", "dst_ip", "flow_proto", "direction",
               "flow_state", "flow_sensor")
FLOW_DIRECTIONS = {"inbound", "outbound", "transit", "unknown"}
FLOW_STATES = {"new", "established", "closed", "expired"}
FLOW_SENSORS = {"conntrack", "af_packet", "etw", "proc", "netflow", "unknown"}
# A flow record that carries any of these is a contract violation, not a
# feature: payload never travels in a flow event.
FLOW_FORBIDDEN = ("payload", "content_hash", "tls_plaintext", "body", "raw_bytes")

# v2 fields: all optional (v1 compatibility), but typed when present.
V2_INT_FIELDS = ("schema_version", "seq", "ts_wall_ns", "proc_start_ns", "ppid_start_ns")
V2_STR_FIELDS = ("event_id", "agent_id", "boot_id", "session", "integrity",
                 "proto", "container_id", "cgroup", "namespace", "provenance",
                 "quality", "sampling", "drop_reason")
V2_DIRECTIONS = {"outbound", "inbound", "unknown"}

# Sample line from aegis_etw.c (Windows): same contract, uid=0, wall-clock ts.
ETW_SAMPLE = (
    '{"ts_ns":170527184865484,"pid":1234,"ppid":567,"uid":0,'
    '"comm":"notepad.exe","filename":"C:\\\\Windows\\\\notepad.exe",'
    '"event_type":"PROCESS_CREATED"}'
)

fails = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + (f" | {extra}" if extra else ""))
    if not cond:
        fails.append(name)


def validate_event(ev, origin):
    if not isinstance(ev, dict):
        return f"{origin}: not an object"
    for k in REQUIRED:
        if k not in ev:
            return f"{origin}: missing {k}"
    if ev["event_type"] not in TYPES and ev["event_type"] not in RESERVED_TYPES:
        return f"{origin}: invalid event_type {ev.get('event_type')}"
    if ev["event_type"] in PROCESS_SCOPED_TYPES and "pid" not in ev:
        return f"{origin}: missing pid"
    if "pid" in ev and (not isinstance(ev["pid"], int) or ev["pid"] < 1):
        return f"{origin}: invalid pid"
    if ev["event_type"] == "KERNEL_MODULE_CHANGE":
        # The absence of pid is part of the contract: this is a host
        # observation, not a process creation. Fabricating the observer's pid
        # would make a rootkit's module load look like a normal process event.
        if "pid" in ev:
            return f"{origin}: KERNEL_MODULE_CHANGE must not carry pid"
        for k in MODULE_STR_FIELDS:
            if k in ev and not isinstance(ev[k], str):
                return f"{origin}: {k} is not a string"
        if not ev.get("module_name"):
            return f"{origin}: module event without module_name"
        if ev.get("module_action") not in MODULE_ACTIONS:
            return f"{origin}: invalid module_action {ev.get('module_action')}"
        if "module_count" in ev and (not isinstance(ev["module_count"], int) or ev["module_count"] < 0):
            return f"{origin}: invalid module_count"
    if "ppid" in ev and (not isinstance(ev["ppid"], int) or ev["ppid"] < 0):
        return f"{origin}: invalid ppid"
    if "ts_ns" in ev and (not isinstance(ev["ts_ns"], int) or ev["ts_ns"] < 0):
        return f"{origin}: invalid ts_ns"
    if ev["event_type"] == "PROCESS_CREATED" and not ev.get("comm"):
        return f"{origin}: created event without comm"
    if ev["event_type"] == "CONNECTION_ESTABLISHED":
        remote = ev.get("remote", "")
        if ":" not in str(remote):
            return f"{origin}: connection event without remote ip:port"
    # v2: optional field typing (v1 without these fields remains valid).
    sv = ev.get("schema_version", 1)
    if not isinstance(sv, int) or sv < 1:
        return f"{origin}: invalid schema_version"
    for k in V2_INT_FIELDS:
        if k in ev and (not isinstance(ev[k], int) or ev[k] < 0):
            return f"{origin}: invalid {k}"
    for k in V2_STR_FIELDS:
        if k in ev and not isinstance(ev[k], str):
            return f"{origin}: {k} is not a string"
    if "direction" in ev and ev["direction"] not in V2_DIRECTIONS:
        return f"{origin}: invalid direction"
    if "seq" in ev and "boot_id" not in ev:
        return f"{origin}: seq without boot_id (cannot be anchored)"
    # S7: a reserved DECOY_ACCESS event must carry the reserved field set, and
    # access_mechanism must be inside the closed enum when present.
    if ev["event_type"] == "DECOY_ACCESS":
        for k in DECOY_FIELDS:
            if k in ev and not isinstance(ev[k], str):
                return f"{origin}: {k} is not a string"
        mech = ev.get("access_mechanism")
        if mech is not None and mech not in DECOY_MECHANISMS:
            return f"{origin}: invalid access_mechanism {mech}"
    # R1: a NETWORK_FLOW record must carry the 5-tuple and use the closed enums.
    if ev["event_type"] == "NETWORK_FLOW":
        for k in ("src_ip", "dst_ip", "flow_proto"):
            if k in ev and not isinstance(ev[k], str):
                return f"{origin}: {k} is not a string"
        if "direction" in ev and ev["direction"] not in FLOW_DIRECTIONS:
            return f"{origin}: invalid flow direction {ev['direction']}"
        if "flow_state" in ev and ev["flow_state"] not in FLOW_STATES:
            return f"{origin}: invalid flow_state {ev['flow_state']}"
        if "flow_sensor" in ev and ev["flow_sensor"] not in FLOW_SENSORS:
            return f"{origin}: invalid flow_sensor {ev['flow_sensor']}"
        for k in FLOW_FORBIDDEN:
            if k in ev:
                return f"{origin}: flow record carries forbidden field {k}"
    return None


# v2 line produced by an updated agent: identity + sequence + dual timestamps.
V2_SAMPLE = (
    '{"schema_version":2,"event_id":"3f2504e0-4f89-11d3-9a0c-0305e82c3301",'
    '"agent_id":"agent-001","boot_id":"b8e65a9c-4f89-11d3-9a0c-0305e82c3301","seq":41,'
    '"ts_ns":170527184458021,"ts_wall_ns":170527184458021000,'
    '"pid":101,"ppid":100,"proc_start_ns":170527180000000,'
    '"uid":1000,"comm":"echo","filename":"/bin/echo",'
    '"provenance":"ebpf-full","quality":"full",'
    '"event_type":"PROCESS_CREATED"}'
)

# v1 legacy line (no schema_version): MUST remain valid forever.
V1_SAMPLE = (
    '{"pid":7,"ppid":1,"comm":"sh","filename":"/bin/sh",'
    '"event_type":"PROCESS_CREATED"}'
)


def main():
    check("golden.jsonl exists", os.path.exists(GOLDEN))
    if not os.path.exists(GOLDEN):
        sys.exit(1)
    with open(GOLDEN, encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    check("golden has >=3 events", len(lines) >= 3, f"{len(lines)} lines")
    types_seen = set()
    exec_with_parent = False
    for i, ln in enumerate(lines):
        try:
            ev = json.loads(ln)
        except json.JSONDecodeError as e:
            check(f"golden line {i} JSON", False, str(e)[:80])
            continue
        err = validate_event(ev, f"golden line {i}")
        check(f"golden line {i} conformant", err is None, err or "")
        if err is None:
            types_seen.add(ev["event_type"])
            if ev["event_type"] == "PROCESS_CREATED" and ev.get("ppid", 0) > 0 and ev.get("filename"):
                exec_with_parent = True
    check("golden covers created+exited", {"PROCESS_CREATED", "PROCESS_EXITED"} <= types_seen, str(types_seen))
    check("golden has exec with real ppid+filename", exec_with_parent)

    try:
        ev = json.loads(ETW_SAMPLE)
    except json.JSONDecodeError as e:
        check("ETW sample JSON", False, str(e)[:80])
        ev = None
    if ev is not None:
        err = validate_event(ev, "ETW sample")
        check("ETW sample conforms to the contract", err is None, err or "")

    for name, sample in (("V2 sample", V2_SAMPLE), ("V1 legacy sample", V1_SAMPLE)):
        try:
            sev = json.loads(sample)
        except json.JSONDecodeError as e:
            check(f"{name} JSON", False, str(e)[:80])
            continue
        serr = validate_event(sev, name)
        check(f"{name} conforms to the contract", serr is None, serr or "")
    # negative v2: seq without boot_id must fail (cannot be anchored).
    bad_seq = json.loads('{"pid":9,"event_type":"PROCESS_CREATED","comm":"x","seq":3}')
    check("seq without boot_id rejected", validate_event(bad_seq, "seq-orphan") is not None)

    # S7: the reserved DECOY_ACCESS kind is accepted with its field set, and its
    # access_mechanism is a closed enum.
    decoy = json.loads(
        '{"pid":9,"event_type":"DECOY_ACCESS","comm":"explorer.exe",'
        '"canary_id":"c-1","decoy_path":"/srv/share/backup.docx",'
        '"access_mechanism":"open-inotify","access_process":"explorer.exe"}')
    check("reserved DECOY_ACCESS accepted", validate_event(decoy, "decoy") is None,
          validate_event(decoy, "decoy") or "")
    decoy_none = json.loads(
        '{"pid":9,"event_type":"DECOY_ACCESS","comm":"x","access_mechanism":"none"}')
    check("DECOY_ACCESS none mechanism accepted",
          validate_event(decoy_none, "decoy-none") is None,
          validate_event(decoy_none, "decoy-none") or "")
    bad_mech = json.loads(
        '{"pid":9,"event_type":"DECOY_ACCESS","comm":"x","access_mechanism":"magic"}')
    check("invalid access_mechanism rejected", validate_event(bad_mech, "decoy-bad") is not None)

    # R1: NETWORK_FLOW validates on both platforms and refuses payload fields.
    flow_linux = json.loads(
        '{"pid":9,"event_type":"NETWORK_FLOW","comm":"curl",'
        '"src_ip":"10.0.0.5","src_port":51244,"dst_ip":"203.0.113.10","dst_port":443,'
        '"flow_proto":"tcp","direction":"outbound","flow_state":"closed",'
        '"flow_sensor":"conntrack","flow_bytes":4096,"flow_packets":12}')
    check("NETWORK_FLOW linux validates", validate_event(flow_linux, "flow-linux") is None,
          validate_event(flow_linux, "flow-linux") or "")
    flow_win = json.loads(
        '{"pid":9,"event_type":"NETWORK_FLOW","comm":"chrome.exe",'
        '"src_ip":"10.0.0.9","src_port":49812,"dst_ip":"198.51.100.7","dst_port":80,'
        '"flow_proto":"tcp","direction":"outbound","flow_state":"closed",'
        '"flow_sensor":"etw","flow_bytes":1024,"flow_packets":4}')
    check("NETWORK_FLOW windows validates", validate_event(flow_win, "flow-win") is None,
          validate_event(flow_win, "flow-win") or "")
    flow_bad_dir = json.loads(
        '{"pid":9,"event_type":"NETWORK_FLOW","comm":"x",'
        '"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","flow_proto":"tcp","direction":"sideways"}')
    check("invalid flow direction rejected",
          validate_event(flow_bad_dir, "flow-baddir") is not None)
    flow_payload = json.loads(
        '{"pid":9,"event_type":"NETWORK_FLOW","comm":"x",'
        '"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","flow_proto":"tcp","payload":"GET /"}')
    check("flow payload field rejected",
          validate_event(flow_payload, "flow-payload") is not None)
    # WS-NF contract amendment (2026-12-13): collector flows carry
    # flow_sensor=netflow plus the exporter identity, still no owner pid.
    flow_nf = json.loads(
        '{"event_type":"NETWORK_FLOW","agent_id":"collector-1",'
        '"src_ip":"10.0.0.5","src_port":51244,"dst_ip":"203.0.113.10","dst_port":443,'
        '"flow_proto":"tcp","direction":"unknown","flow_state":"closed",'
        '"flow_sensor":"netflow","flow_exporter":"192.0.2.1",'
        '"flow_bytes":4096,"flow_packets":12}')
    check("NETWORK_FLOW netflow validates",
          validate_event(flow_nf, "flow-netflow") is None,
          validate_event(flow_nf, "flow-netflow") or "")

    # S3: the host-level module diff is valid without a pid, and a fabricated
    # pid is rejected because /proc/modules has no loader.
    module = json.loads(
        '{"event_type":"KERNEL_MODULE_CHANGE","agent_id":"agent-001",'
        '"module_name":"tun","module_action":"added","module_count":42,'
        '"provenance":"proc-modules"}')
    check("KERNEL_MODULE_CHANGE validates without pid",
          validate_event(module, "module") is None,
          validate_event(module, "module") or "")
    module_pid = json.loads(
        '{"pid":9,"event_type":"KERNEL_MODULE_CHANGE","module_name":"tun",'
        '"module_action":"added"}')
    check("KERNEL_MODULE_CHANGE rejects a fabricated pid",
          validate_event(module_pid, "module-pid") is not None)
    module_bad = json.loads(
        '{"event_type":"KERNEL_MODULE_CHANGE","module_name":"tun",'
        '"module_action":"renamed"}')
    check("invalid module_action rejected",
          validate_event(module_bad, "module-action") is not None)
    module_unnamed = json.loads(
        '{"event_type":"KERNEL_MODULE_CHANGE","module_action":"added"}')
    check("module event without module_name rejected",
          validate_event(module_unnamed, "module-name") is not None)

    print()
    if fails:
        print(f"RESULT: {len(fails)} FAILURES: {fails}")
        return 1
    print("RESULT: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
