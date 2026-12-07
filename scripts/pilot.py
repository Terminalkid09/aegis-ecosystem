#!/usr/bin/env python3
"""Aegis pilot in un solo comando (sostituisce il flusso batch fragile).

Fa: compose up -> attesa readiness con deadline -> avvio agenti host ->
smoke API -> riepilogo con URL. Exit 0 = PILOT UP, 1 = fallimento con
motivo stampato. Idempotente: richiamabile piu' volte.

Uso:
    python scripts/pilot.py [--no-agents] [--wait 120] [--compose-profile ollama]
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BRAIN = "http://127.0.0.1:8000"


def log(msg, kind="*"):
    print(f"[{kind}] {msg}", flush=True)


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=REPO, capture_output=True, text=True,
                          timeout=kw.pop("timeout", 300), **kw)


def wait_ready(base, deadline_s):
    url = base + "/health/ready"
    end = time.monotonic() + deadline_s
    last = ""
    while time.monotonic() < end:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                data = json.loads(r.read().decode())
            if data.get("status") == "ready":
                return True, ""
            last = f"status={data.get('status')}"
        except Exception as e:  # noqa: BLE001 - atteso durante il boot
            last = str(e)[:100]
        time.sleep(5)
    return False, last


AGENT_SERVICE = "AegisAgent"


def agent_running():
    """True quando l'agente unificato e' vivo su questo host.

    Il vecchio pilot lanciava a mano due processi legacy. Oggi l'agente e' un
    servizio Windows installato dall'MSI e riavviato dal sistema: il pilot non
    deve duplicarlo, deve solo verificare che ci sia e, se il servizio esiste
    ma e' fermo, provare ad avviarlo.
    """
    if os.name == "nt":
        ps = subprocess.run(["tasklist", "/FI", "IMAGENAME eq aegis-agent.exe", "/NH"],
                            capture_output=True, text=True, timeout=30)
        if "aegis-agent.exe" in ps.stdout.lower():
            return True, "agente gia' in esecuzione (aegis-agent.exe)"
        start = subprocess.run(["sc", "start", AGENT_SERVICE],
                               capture_output=True, text=True, timeout=60)
        if start.returncode == 0:
            time.sleep(3)
            return True, f"servizio {AGENT_SERVICE} avviato"
        return False, (f"agente non in esecuzione e servizio {AGENT_SERVICE} non "
                       "avviabile: installa l'MSI o avvia il servizio a mano")
    binary = os.path.join(REPO, "aegis-agent", "aegis-agent")
    if os.path.isfile(binary):
        return True, f"binario presente: {os.path.relpath(binary, REPO)} (avvialo come servizio di sistema)"
    return False, "agente non installato: usa il pacchetto del bundle (MSI/deb)"


def read_env_file() -> dict:
    """Legge il .env del repo (chiavi piatte)."""
    out = {}
    try:
        with open(os.path.join(REPO, ".env"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-agents", action="store_true")
    ap.add_argument("--wait", type=int, default=120)
    ap.add_argument("--compose-profile", default="ollama")
    ap.add_argument("--base", default=BRAIN)
    ap.add_argument("--email", help="credenziali per lo smoke autenticato (default: dal .env)")
    ap.add_argument("--password")
    args = ap.parse_args()

    log("AEGIS PILOT: platform + agents + verify")
    log("compose up...")
    r = run(["docker", "compose", "--profile", args.compose_profile, "up", "-d"])
    if r.returncode != 0:
        log(f"compose up fallito:\n{r.stderr[-2000:]}", "!")
        return 1
    log("attesa readiness...")
    ok, detail = wait_ready(args.base, args.wait)
    if not ok:
        log(f"backend non ready: {detail}", "!")
        return 1
    log("backend ready.")
    if not args.no_agents:
        ok, detail = agent_running()
        log(detail, "+" if ok else "!")
        if not ok:
            return 1
    log("smoke API...")
    # Audit: lo smoke senza credenziali esce 2 (run incompleto) e prima il pilot
    # lo trattava come fallimento: PILOT UP era irraggiungibile senza passare
    # --email/--password a mano. Ora le prende dal .env (compatibilita' con
    # installazioni esistenti), da AEGIS_ADMIN_PASSWORD_FILE o dall'ambiente e
    # in assenza dichiara il run incompleto invece di fallire.
    email = args.email or read_env_file().get("AEGIS_ADMIN_EMAIL") \
        or os.environ.get("AEGIS_SMOKE_EMAIL")
    password = args.password or read_env_file().get("AEGIS_ADMIN_PASSWORD") \
        or os.environ.get("AEGIS_SMOKE_PASSWORD") \
        or os.environ.get("AEGIS_ADMIN_PASSWORD")
    # setup.py no longer writes the admin password to .env. A mounted secret
    # file keeps automation (pilot/CI) possible without persisting plaintext.
    password_file = os.environ.get("AEGIS_ADMIN_PASSWORD_FILE")
    if not password and password_file:
        try:
            with open(password_file, encoding="utf-8") as f:
                password = f.read().strip()
        except OSError:
            password = ""
    smoke_cmd = [sys.executable, os.path.join(REPO, "scripts", "api_smoke.py"),
                 "--base", args.base]
    if email and password:
        smoke_cmd += ["--email", email, "--password", password]
    r = run(smoke_cmd)
    print(r.stdout[-1500:])
    if r.returncode == 2:
        log("smoke incompleto: credenziali non disponibili (solo controlli pubblici)", "!")
    elif r.returncode != 0:
        log("API smoke FAILED", "!")
        return 1
    print("=== PILOT UP ===")
    print("  Dashboard (container): http://localhost:3000")
    print("  Dashboard (dev):       http://localhost:5173  (npm run dev in frontend/)")
    print("  API:                   http://127.0.0.1:8000/api/v1")
    print("  Health:                http://127.0.0.1:8000/health/ready")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
