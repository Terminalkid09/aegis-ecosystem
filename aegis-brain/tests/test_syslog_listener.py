"""Listener syslog: meccanica della coda e accodamento dei messaggi.

Il listener è il pezzo che permette a un firewall o a un rsyslog di puntare
direttamente sulla piattaforma. Qui si verifica ciò che può rompersi in
produzione senza toccare il DB: che un syslog storm non accumuli memoria,
che i datagrammi siano decodificati e accodati, e che lo stato esposto
dall'health sia coerente.
"""
from app.ingest.parsers.syslog import syslog_row
from app.services.syslog_events import build_rows
from app.services.syslog_server import MAX_QUEUE, SyslogListener, _UdpProtocol


def _listener(**kwargs) -> SyslogListener:
    # Porta 0 = nessuna porta reale: qui si testa solo l'accodamento.
    kwargs.setdefault("port", 0)
    kwargs.setdefault("with_tcp", False)
    return SyslogListener(host="127.0.0.1", **kwargs)


def test_offer_enqueues_and_counts_received():
    listener = _listener()
    listener.offer("<134>1 2026-09-15T12:00:01Z web-01 sshd - Failed password")
    assert listener.stats["received"] == 1
    assert listener.stats["dropped"] == 0
    assert listener.queue.qsize() == 1
    line, peer = listener.queue.get_nowait()
    assert line.startswith("<134>1")
    assert peer is None


def test_queue_full_drops_instead_of_growing():
    """Un produttore più veloce del consumatore non deve uccidere il processo."""
    listener = _listener()
    for i in range(MAX_QUEUE):
        listener.offer(f"msg-{i}")
    assert listener.queue.qsize() == MAX_QUEUE
    # Oltre la capacità: si scarta e si conta, la memoria resta limitata.
    listener.offer("msg-overflow")
    assert listener.queue.qsize() == MAX_QUEUE
    assert listener.stats["dropped"] == 1
    assert listener.stats["received"] == MAX_QUEUE + 1


def test_udp_datagram_is_decoded_and_trimmed():
    listener = _listener()
    protocol = _UdpProtocol(listener)
    protocol.datagram_received(
        b"<13>Sep 15 12:00:01 host app[1]: hello\r\n", ("203.0.113.7", 514))
    line, peer = listener.queue.get_nowait()
    assert line == "<13>Sep 15 12:00:01 host app[1]: hello"
    assert peer == ("203.0.113.7", 514)


def test_udp_empty_datagram_is_ignored():
    listener = _listener()
    protocol = _UdpProtocol(listener)
    protocol.datagram_received(b"\r\n", ("203.0.113.7", 514))
    assert listener.queue.qsize() == 0
    assert listener.stats["received"] == 0


def test_per_source_rate_limit_drops_excess():
    listener = _listener(rate_limit_per_min=2)
    peer = ("203.0.113.7", 514)
    for i in range(3):
        listener.offer(f"msg-{i}", peer)
    assert listener.queue.qsize() == 2
    assert listener.stats["received"] == 3
    assert listener.stats["rate_limited"] == 1
    assert listener.stats["dropped"] == 1


def test_rate_limit_is_per_source_and_can_be_disabled():
    listener = _listener(rate_limit_per_min=1)
    listener.offer("a-1", ("203.0.113.7", 514))
    listener.offer("a-2", ("203.0.113.7", 514))
    listener.offer("b-1", ("203.0.113.8", 514))
    assert listener.queue.qsize() == 2
    assert listener.stats["rate_limited"] == 1

    unlimited = _listener(rate_limit_per_min=0)
    for i in range(5):
        unlimited.offer(f"m-{i}", ("203.0.113.9", 514))
    assert unlimited.queue.qsize() == 5
    assert unlimited.stats["rate_limited"] == 0


def test_health_reports_state_before_start():
    listener = _listener(port=5514)
    health = listener.health()
    assert health["running"] is False
    assert health["tcp"] is False
    assert health["bind"] == "127.0.0.1:5514"
    assert health["queue_capacity"] == MAX_QUEUE
    for key in ("received", "dropped", "ingested", "stored", "alerts", "errors"):
        assert health[key] == 0


async def test_start_and_stop_bind_udp_and_tcp():
    """Il ciclo di vita reale: si lega una porta effimera, si chiude pulito."""
    listener = SyslogListener(host="127.0.0.1", port=0, with_tcp=True)
    await listener.start()
    assert listener._running is True
    # Con porta 0 il sistema operativo assegna la porta: il listener deve
    # comunque essere in ascolto su UDP e TCP.
    assert listener._transports, "UDP non è stato legato"
    assert listener._server is not None, "TCP non è stato legato"
    await listener.stop()
    assert listener._running is False
    assert not listener._transports
    assert listener._server is None


async def test_double_start_is_idempotent():
    listener = SyslogListener(host="127.0.0.1", port=0, with_tcp=False)
    await listener.start()
    first = list(listener._transports)
    await listener.start()          # seconda chiamata: no-op
    assert listener._transports == first
    await listener.stop()


async def test_stop_is_safe_without_start():
    listener = _listener()
    await listener.stop()           # non deve sollevare
    assert listener._running is False


# ── riga grezza per `syslog_events` (A7) ────────────────────────────────────

def test_rfc5424_row_maps_pri_host_app_and_message():
    row = syslog_row("<134>1 2026-09-15T12:00:01Z web-01 sshd 42 ID47 - "
                     "Failed password for root from 203.0.113.9 port 22 ssh2")
    assert row["facility"] == 16      # 134 // 8 = local0
    assert row["severity"] == 6       # 134 % 8  = info
    assert row["hostname"] == "web-01"
    assert row["app_name"] == "sshd"
    assert row["message"].startswith("Failed password for root")
    assert row["raw"].startswith("<134>1")


def test_rfc3164_row_maps_tag_and_message():
    row = syslog_row("<13>Sep 15 12:00:01 host app[1]: hello")
    assert row["facility"] == 1       # 13 // 8 = user
    assert row["severity"] == 5       # 13 % 8  = notice
    assert row["hostname"] == "host"
    assert row["app_name"] == "app"
    assert row["message"] == "hello"


def test_line_without_pri_is_kept_without_facility():
    """Durante un'indagine conta anche la riga che non si è capita."""
    row = syslog_row("relay grammar broken, no PRI here")
    assert row["facility"] is None
    assert row["severity"] is None
    assert row["message"] == "relay grammar broken, no PRI here"


def test_blank_line_produces_no_row():
    assert syslog_row("   ") is None
    assert syslog_row("") is None


def test_build_rows_skips_blanks_and_keeps_order():
    rows = build_rows(["<13>Sep 15 12:00:01 a app: one", "", "garbage",
                       "<13>Sep 15 12:00:02 b app: two"])
    assert len(rows) == 3
    assert rows[0]["message"] == "one" and rows[-1]["message"] == "two"
    # La colonna `message` è NOT NULL: nessuna riga può arrivare vuota al DB.
    assert all(row["message"] for row in rows)
