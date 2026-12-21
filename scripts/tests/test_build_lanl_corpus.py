"""Tests for the full LANL auth+proc+flows+dns corpus builder."""
import gzip
import json

from scripts.build_lanl_corpus import (
    derived_malicious, load_redteam_windows, merge_jsonl, select_tagged,
)


def test_derived_windows_are_source_pair_and_time_bounded():
    by_src = {"C17693": [1000], "C2519": [5000]}
    by_pair = {("C17693", "C1003"): [1000]}
    windows = {"proc": 60, "flows": 60, "dns": 300}
    assert derived_malicious("proc", ["1060", "U1", "C17693", "P1", "Start"], by_src, by_pair, windows)
    assert derived_malicious("proc", ["1061", "U1", "C17693", "P1", "Start"], by_src, by_pair, windows) is False
    assert derived_malicious("proc", ["1000", "U1", "C999", "P1", "Start"], by_src, by_pair, windows) is False
    assert derived_malicious("flows", ["1059", "1", "C17693", "1", "C1003", "2", "tcp", "1", "1"], by_src, by_pair, windows)
    assert derived_malicious("flows", ["1060", "1", "C17693", "1", "C999", "2", "tcp", "1", "1"], by_src, by_pair, windows) is False
    assert derived_malicious("dns", ["1300", "C17693", "C1003"], by_src, by_pair, windows)
    assert derived_malicious("dns", ["1301", "C17693", "C1003"], by_src, by_pair, windows) is False
    assert derived_malicious("auth", ["1000", "U1", "U1", "C17693", "C1003"], by_src, by_pair, windows) is False


def test_select_tagged_keeps_all_redteam_rows_and_deterministic_sample(tmp_path):
    red = tmp_path / "redteam.txt"
    red.write_text("1000,U1@DOM1,C17693,C1003\n", encoding="utf-8")
    src = tmp_path / "proc.txt.gz"
    lines = [
        "900,U9,C999,P0,Start",       # line 1, not sampled
        "1000,U1,C17693,P1,Start",    # line 2, redteam match M
        "2000,U1,C17693,P2,End",      # line 3, outside window, not sampled
        "1002,U1,C999,P3,Start",      # line 4, B (sample_rate=2)
        "1003,U1,C999,P4,End",        # line 5
        "1004,U1,C999,P5,Start",      # line 6, B
    ]
    with gzip.open(src, "wt", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    out = tmp_path / "proc-selected.tsv"
    result = select_tagged(
        "proc", str(src), out, str(red),
        {"proc": 60, "flows": 60, "dns": 300}, sample_rate=2,
    )
    assert result["raw_lines"] == 6
    assert result["selected_malicious"] == 1
    assert result["selected_benign"] == 2
    tagged = out.read_text(encoding="utf-8").splitlines()
    assert tagged == [
        "M\t1000,U1,C17693,P1,Start",
        "B\t1002,U1,C999,P3,Start",
        "B\t1004,U1,C999,P5,Start",
    ]


def test_load_redteam_windows_and_merge_jsonl_sorted(tmp_path):
    red = tmp_path / "redteam.txt"
    red.write_text("100,U1,C1,C2\n50,U2,C1,C3\n", encoding="utf-8")
    by_src, by_pair = load_redteam_windows(str(red))
    assert by_src == {"C1": [50, 100]}
    assert by_pair == {("C1", "C2"): [100], ("C1", "C3"): [50]}
    a = tmp_path / "a.jsonl"
    b = tmp_path / "b.jsonl"
    a.write_text(json.dumps({"ts": "2015-01-01T00:00:10Z", "host": "h1"}) + "\n"
                 + json.dumps({"ts": "2015-01-01T00:00:01Z", "host": "h2"}) + "\n",
                 encoding="utf-8")
    b.write_text(json.dumps({"ts": "2015-01-01T00:00:05Z", "host": "h3"}) + "\n",
                 encoding="utf-8")
    out = tmp_path / "merged.jsonl"
    empty1, empty2 = tmp_path / "empty1.jsonl", tmp_path / "empty2.jsonl"
    empty1.write_text("", encoding="utf-8")
    empty2.write_text("", encoding="utf-8")
    merged = merge_jsonl({"auth": a, "proc": b, "flows": empty1, "dns": empty2}, out)
    assert merged["rows"] == 3
    assert [json.loads(l)["host"] for l in out.read_text(encoding="utf-8").splitlines()] == [
        "h2", "h3", "h1",
    ]
