"""T1/W0: la prova che il conteggio sopravvive a piu' processi.

`test_observability.py` gira in un processo solo: con il vecchio registry in
memoria passava tutto e il difetto restava, perche' ogni worker contava per
se'. Qui due processi figli scrivono nello stesso `PROMETHEUS_MULTIPROC_DIR`,
come fanno i worker uvicorn, e un terzo processo legge il totale: e' l'unico
modo di verificare l'accettazione di W0 senza Docker.
"""
import os
import re
import subprocess
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CHILD = textwrap.dedent(
    """
    import sys
    from app.core.metrics import inc, set_gauge
    inc("aegis_events_received_total", 5, 'agent="a",type="t"')
    set_gauge("aegis_sensor_state", 1, 'agent="a"')
    sys.stdout.write("ok")
    """
)

RENDER = (
    "import sys; from app.core.metrics import render_prometheus; "
    "sys.stdout.write(render_prometheus())"
)


def _run(code: str, env: dict) -> str:
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def _sample(text: str, name: str) -> float:
    match = re.search(rf"^{re.escape(name)} (\S+)$", text, re.MULTILINE)
    assert match, f"campione assente: {name}\n{text}"
    return float(match.group(1))


def test_two_workers_are_summed_by_one_scrape(tmp_path):
    env = os.environ.copy()
    env["PROMETHEUS_MULTIPROC_DIR"] = str(tmp_path)

    _run(CHILD, env)
    _run(CHILD, env)

    text = _run(RENDER, env)
    # 5 + 5: il totale non dipende da quale worker ha servito la scrape.
    assert _sample(text, 'aegis_events_received_total{agent="a",type="t"}') == 10.0


def test_series_survives_the_worker_that_wrote_it(tmp_path):
    """Un worker che muore non deve portarsi via il suo pezzo di storia: il
    file mmap resta e il collector multiprocesso lo legge."""
    env = os.environ.copy()
    env["PROMETHEUS_MULTIPROC_DIR"] = str(tmp_path)

    _run(CHILD, env)  # il processo esce subito dopo aver scritto
    text = _run(RENDER, env)

    assert 'aegis_events_received_total{agent="a",type="t"} 5.0' in text
    # Gauge di stato: due worker che riportano lo stesso fatto danno 1, non 2.
    assert _sample(text, 'aegis_sensor_state{agent="a"}') == 1.0


def test_state_gauge_is_max_not_sum(tmp_path):
    env = os.environ.copy()
    env["PROMETHEUS_MULTIPROC_DIR"] = str(tmp_path)

    _run(CHILD, env)
    _run(CHILD, env)
    text = _run(RENDER, env)

    assert _sample(text, 'aegis_sensor_state{agent="a"}') == 1.0
