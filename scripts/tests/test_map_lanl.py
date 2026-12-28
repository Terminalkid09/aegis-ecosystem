"""LANL mapper tests: exact redteam ground truth and timestamp anchoring."""
import json
from pathlib import Path

from scripts.map_lanl_to_ueba import main, map_rows, load_redteam


def test_auth_exact_redteam_label_and_anchor(tmp_path):
    red = tmp_path / "redteam.txt"
    red.write_text("150885,U620@DOM1,C17693,C1003\n", encoding="utf-8")
    rows = [
        "150885,U620@DOM1,U620@DOM1,C17693,C1003,NTLM,Network,LogOn,Success\n",
        "150885,U999@DOM1,U999@DOM1,C17693,C1003,NTLM,Network,LogOn,Success\n",
        "150890,U620@DOM1,U620@DOM1,C17693,C1003,NTLM,Network,LogOff,Success\n",
    ]
    keys, _ = load_redteam(str(red))
    from datetime import datetime, timezone
    mapped = list(map_rows("auth", rows, datetime(2015, 1, 1, tzinfo=timezone.utc), keys, False))
    assert len(mapped) == 2  # LogOff skipped
    assert mapped[0]["label"] == "malicious"
    assert mapped[0]["kind"] == "AUTH_LOGON"
    assert mapped[0]["ts"] == "2015-01-02T17:54:45Z"
    assert mapped[1]["label"] == "unlabeled"


def test_tagged_proc_and_flow_mapping(tmp_path):
    proc = tmp_path / "proc.tsv"
    proc.write_text("M\t150885,U1@DOM1,C1003,P47,Start\nB\t150900,U1@DOM1,C1003,P47,End\n", encoding="utf-8")
    out = tmp_path / "corpus.jsonl"
    manifest = tmp_path / "manifest.json"
    assert main(["--source", "proc", "--input", str(proc), "--tagged",
                 "--out", str(out), "--manifest", str(manifest)]) == 0
    rows = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["kind"] == "PROCESS_CREATED"
    assert rows[0]["label"] == "malicious"
    assert rows[0]["process_name"] == "P47"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["rows"] == 1 and data["labels"] == {"malicious": 1}
    assert data["provenance"]["dataset"] and data["sha256"]


def test_dns_maps_resolved_host_and_marks_dns_protocol():
    from datetime import datetime, timezone
    mapped = list(map_rows(
        "dns", ["10,C1001,C2002\n"],
        datetime(2015, 1, 1, tzinfo=timezone.utc), set(), False,
    ))
    assert len(mapped) == 1
    assert mapped[0]["kind"] == "NETWORK_FLOW"
    assert mapped[0]["src_ip"] == "C1001"
    assert mapped[0]["dst_ip"] == "C2002"
    assert mapped[0]["flow_proto"] == "dns"
    assert mapped[0]["label"] == "unlabeled"
