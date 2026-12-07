#!/usr/bin/env python3
"""Tour della release: walkthrough reale, misurato, generato solo da un tag.

Non e' una registrazione e non e' una simulazione: ogni numero del tour arriva
dalla risposta dello stack in esecuzione agli stessi payload sintetici usati dai
test SIEM (`aegis-brain/tests/corpus/logs`, formati reali di Zeek, Suricata,
syslog e Windows Event Log).

Il tour esiste solo su un tag, di proposito: la pagina nella console e' un
artefatto della release, viene rigenerata a ogni tag e un build di sviluppo non
puo' mostrare numeri vecchi o inventati.

Uso:
    python scripts/demo.py                     # HEAD deve essere un tag esatto
    python scripts/demo.py --tag v5.0.0 --dry-run
    python scripts/demo.py --tag v5.0.0        # scrive il tour per l'immagine

Il JSON prodotto e' quello che `GET /api/v1/demo/tour` serve (l'immagine lo
porta in /app/demo/release-tour.json) e che la pagina `Release Tour` riproduce.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# Il corpus e i builder sono gli stessi script della demo SIEM: una sola fonte
# di verita' per i payload, nessun campione duplicato.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from siem_demo import build as build_siem_payloads  # noqa: E402
from siem_demo import send as send_ingest  # noqa: E402

SCHEMA = "aegis.release-tour/1"
DEFAULT_OUT = REPO / "aegis-brain" / "demo" / "release-tour.json"

# (scenario, titolo, pagina della console, cosa deve guardare chi presenta)
SCENARIOS = (
    ("bruteforce", "Brute force: cinque fallimenti e un successo", "alerts",
     "Soglia e sequenza sullo stesso host: l'alert nasce dalla correlazione, "
     "non da un match isolato."),
    ("windows-persistence", "Persistenza Windows: servizio, task, gruppo admin", "incidents",
     "Eventi del Security Log normalizzati: l'incidente raggruppa la catena, "
     "non il singolo evento."),
    ("dns-tunneling", "DNS tunneling dal log Zeek", "search",
     "Query lunghe verso lo stesso dominio: ricerca sui campi normalizzati, "
     "nessun evento inventato."),
    ("web-attack", "Download di eseguibili dal proxy", "timeline",
     "Proxy e web server nella stessa timeline: il contesto e' l'ordine reale "
     "degli eventi."),
)

MEASURED = ("stored", "sigma", "correlation", "alerts", "duplicates")


def _log(message: str, kind: str = "*") -> None:
    print(f"[{kind}] {message}", flush=True)


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=REPO, text=True).strip()


def exact_tag() -> str:
    """Tag esatto su HEAD, o stringa vuota. Nessun 'nearest tag'."""
    try:
        return _git("describe", "--exact-match", "--tags", "HEAD")
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def stack_info(base_url: str) -> dict:
    """Versione dello stack: senza stack vivo non esiste un tour da mostrare."""
    url = f"{base_url.rstrip('/')}/"
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        _log(f"stack non raggiungibile su {url}: {type(exc).__name__}: {exc}", "!")
        raise SystemExit(1)
    return {"service": str(payload.get("service") or ""),
            "version": str(payload.get("version") or "")}


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tag", default="",
                        help="tag della release; default: tag esatto su HEAD")
    parser.add_argument("--base-url",
                        default=os.getenv("AEGIS_BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--api-key", default=os.getenv("AEGIS_API_KEY", ""))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--dry-run", action="store_true",
                        help="mostra il piano senza inviare payload e senza scrivere file")
    args = parser.parse_args()

    tag = args.tag.strip() or exact_tag()
    if not tag:
        _log("la demo esiste solo su un tag di release: fai `git tag vX.Y.Z` su "
             "questo commit, oppure passa --tag", "!")
        return 2
    version = tag.lstrip("v")
    commit = _git("rev-parse", "--short", "HEAD")

    if args.dry_run:
        _log(f"tag={tag} version={version} commit={commit} base={args.base_url}")
        for name, title, page, _note in SCENARIOS:
            rows = sum(len(payload.splitlines())
                       for _parser, _hint, payload in build_siem_payloads(name))
            _log(f"  {name}: {rows} righe -> pagina {page} ({title})", "-")
        _log("dry-run: nessun payload inviato, nessun file scritto")
        return 0

    if not args.api_key:
        _log("serve la API key di ingestione: --api-key oppure AEGIS_API_KEY", "!")
        return 2

    info = stack_info(args.base_url)
    run_id = uuid.uuid4().hex[:6]
    started = datetime.now(timezone.utc)
    clock = time.perf_counter()
    _log(f"tour {tag}: stack {info['version'] or 'unknown'}, run={run_id}")

    totals = {key: 0 for key in MEASURED}
    steps: list[dict] = []
    for name, title, page, note in SCENARIOS:
        measured = {key: 0 for key in MEASURED}
        sources: list[str] = []
        for parser_name, source_hint, payload in build_siem_payloads(name):
            source = f"release-{name}-{source_hint}-{run_id}"
            sources.append(source)
            try:
                result = send_ingest(args.base_url, args.api_key, parser_name, source, payload)
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")[:300]
                _log(f"{name}: HTTP {exc.code} {detail}", "!")
                return 1
            except urllib.error.URLError as exc:
                _log(f"{name}: {exc}", "!")
                return 1
            for key in MEASURED:
                measured[key] += int(result.get(key, 0) or 0)
        for key in MEASURED:
            totals[key] += measured[key]
        steps.append({"id": name, "title": title, "page": page, "note": note,
                      "sources": sources, "measured": measured})
        _log(f"{name}: stored={measured['stored']} sigma={measured['sigma']} "
             f"correlation={measured['correlation']} alerts={measured['alerts']}", "+")

    duration = round(time.perf_counter() - clock, 2)
    tour = {
        "schema": SCHEMA,
        "release": {"tag": tag, "version": version, "commit": commit,
                    "generated_at": started.isoformat()},
        "run": {"service": info["service"], "stack_version": info["version"],
                "base_url": args.base_url, "started_at": started.isoformat(),
                "duration_s": duration},
        "summary": totals,
        "steps": steps,
    }

    out = Path(args.out)
    if not out.is_absolute():
        out = (REPO / out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes((json.dumps(tour, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))

    print()
    _log(f"eventi salvati ....... {totals['stored']}")
    _log(f"match Sigma .......... {totals['sigma']}")
    _log(f"match correlazione ... {totals['correlation']}")
    _log(f"alert creati ......... {totals['alerts']}")
    _log(f"durata ............... {duration}s")
    _log(f"tour scritto in {out}")
    _log("apri la console -> Release Tour")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        _log("interrotto", "!")
        sys.exit(130)
    except SystemExit:
        raise
    except Exception as exc:  # un generatore di tour non deve morire in silenzio
        _log(f"errore non gestito: {type(exc).__name__}: {exc}", "!")
        sys.exit(1)
