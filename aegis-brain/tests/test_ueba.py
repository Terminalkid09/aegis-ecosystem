"""UEBA baseline engine tests: cold start, timezone, malformed, Redis reset, bound."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.services.ueba import (
    UEBAEngine, derive_login_session, median, robust_score,
)



class FakeRedis:
    """Minimal async Redis surface used by the engine."""

    def __init__(self):
        self.data = {}
        self.ttl = {}
        self.hashes = {}
        self.lists = {}
        self.sets = {}

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.data:
            return False
        self.data[key] = value
        if ex:
            self.ttl[key] = ex
        return True

    async def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    async def sismember(self, key, member):
        return member in self.sets.get(key, set())

    async def sadd(self, key, member):
        self.sets.setdefault(key, set()).add(member)

    async def scard(self, key):
        return len(self.sets.get(key, set()))

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    async def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key, mapping=None):
        self.hashes.setdefault(key, {}).update(mapping or {})

    async def hincrby(self, key, field, amount=1):
        h = self.hashes.setdefault(key, {})
        h[field] = int(h.get(field, 0)) + amount
        return h[field]

    async def lpush(self, key, value):
        self.lists.setdefault(key, []).insert(0, value)

    async def ltrim(self, key, start, end):
        self.lists[key] = self.lists.get(key, [])[start:end + 1]

    async def lrange(self, key, start, end):
        values = self.lists.get(key, [])
        return list(reversed(values)) if start == 0 and end == -1 else values[start:end + 1]

    async def expire(self, key, seconds):
        self.ttl[key] = seconds

    async def delete(self, *keys):
        removed = 0
        for key in keys:
            for store in (self.data, self.hashes, self.lists, self.sets, self.ttl):
                if key in store:
                    del store[key]
                    removed += 1
        return removed


def _proc(ts, host="pc-01", user="alice", session="s1", process="powershell.exe", eid=None):
    return SimpleNamespace(
        timestamp=ts, event_type="PROCESS_CREATED", hostname=host, agent_id="a1",
        user=user, session_id=session, process_name=process, event_id=eid,
    )


def _flow(ts, host="pc-01", dst="1.1.1.1", dns=None, proto=None):
    return SimpleNamespace(
        timestamp=ts, event_type="NETWORK_FLOW", hostname=host, agent_id="a1",
        dst_ip=dst, dns_qname=dns, flow_proto=proto, event_id=None,
    )


def test_robust_statistics_median_and_mad():
    assert median([1, 3, 5]) == 3
    assert median([1, 3, 5, 7]) == 4
    score, med, mad = robust_score(12, [1, 2, 3, 4, 5])
    assert med == 3 and mad == 1
    assert score > 5
    assert robust_score(5, [5, 5, 5])[0] == 0
    assert robust_score(9, [5, 5, 5])[0] == 10
    # Count baselines use a one-event/minute floor instead of score 10 on MAD=0.
    assert robust_score(5, [5, 5, 5], min_scale=1.0)[0] == 0
    assert robust_score(6, [5, 5, 5], min_scale=1.0)[0] == 1.0
    assert robust_score(9, [5, 5, 5], min_scale=1.0)[0] == 4.0


def test_login_session_quality_and_missing_fields():
    ok = derive_login_session(_proc(datetime.now(timezone.utc)))
    assert ok["quality"] == "ok" and ok["session_id"] == "s1"
    degraded = derive_login_session(_proc(datetime.now(timezone.utc), user="", session=""))
    assert degraded["quality"] == "degraded" and degraded["user"] is None


async def test_cold_start_does_not_alert_new_process():
    engine = UEBAEngine(client=FakeRedis(), cold_start_events=5, cooldown_s=60)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    alerts = []
    for i in range(4):
        alerts += await engine.analyze_event(_proc(base + timedelta(seconds=i), process="cmd.exe"))
    # fifth host event is still inside cold start -> learned, not alerted
    alerts += await engine.analyze_event(_proc(base + timedelta(seconds=5), process="evil.exe"))
    assert alerts == []
    # after cold start, a never-seen process alerts
    later = await engine.analyze_event(_proc(base + timedelta(seconds=6), process="evil2.exe"))
    assert len(later) == 1 and later[0]["kind"] == "new_process"


async def test_new_process_alerts_after_cold_start_and_cooldown_bounds_volume():
    engine = UEBAEngine(client=FakeRedis(), cold_start_events=2, cooldown_s=60)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for i in range(3):
        await engine.analyze_event(_proc(base + timedelta(seconds=i), process="cmd.exe"))
    first = await engine.analyze_event(_proc(base + timedelta(seconds=4), process="evil.exe"))
    assert len(first) == 1 and first[0]["kind"] == "new_process"
    assert first[0]["severity"] == "MEDIUM"
    second = await engine.analyze_event(_proc(base + timedelta(seconds=5), process="evil2.exe"))
    third = await engine.analyze_event(_proc(base + timedelta(seconds=6), process="evil3.exe"))
    # cooldown is per host: a burst of new processes produces one alert
    assert second == [] and third == []


async def test_login_histogram_uses_utc_and_needs_min_samples():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, cold_start_events=999, cooldown_s=60)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for i in range(3):
        await engine.analyze_event(_proc(base + timedelta(minutes=i), user="bob"))
    # 03:00 UTC (05:00 in a +02 timezone) is a new hour for bob -> alert
    shifted = datetime(2026, 12, 19, 5, 0, tzinfo=timezone(timedelta(hours=2)))
    alerts = await engine.analyze_event(_proc(shifted, user="bob"))
    assert len(alerts) == 1 and alerts[0]["kind"] == "unusual_login_hour"
    assert alerts[0]["observed"]["hour_utc"] == 3
    assert alerts[0]["baseline"]["samples"] == 3


async def test_auth_logon_uses_login_hour_without_new_process():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=2, cold_start_events=0, cooldown_s=60)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for i in range(2):
        await engine.analyze_event(SimpleNamespace(
            timestamp=base + timedelta(minutes=i), event_type="AUTH_LOGON",
            hostname="pc-01", user="bob", session_id="s1", process_name=None,
            event_id=f"a{i}",
        ))
    alerts = await engine.analyze_event(SimpleNamespace(
        timestamp=base.replace(hour=3), event_type="AUTH_LOGON",
        hostname="pc-02", user="bob", session_id="s2", process_name=None,
        event_id="a3",
    ))
    assert len(alerts) == 1
    assert alerts[0]["kind"] == "unusual_login_hour"
    assert alerts[0]["baseline"]["samples"] == 2


async def test_redis_restart_resets_to_cold_start():
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=2, cold_start_events=1, cooldown_s=60)
    for i in range(2):
        await engine.analyze_event(_proc(base + timedelta(minutes=i), process="cmd.exe"))
    assert await engine.analyze_event(_proc(base + timedelta(minutes=3), process="x.exe"))
    # simulated Redis restart: empty client means cold start again, no alert
    engine2 = UEBAEngine(client=FakeRedis(), min_samples=2, cold_start_events=10)
    assert await engine2.analyze_event(_proc(base + timedelta(minutes=4), process="y.exe")) == []


async def test_dns_and_tcp_rate_baseline_and_cooldown():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    # three slow minutes: 1 event each
    for m in range(3):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), dns="example.com"))
    # burst in minute 3: the zero-MAD baseline keeps a 1/min scale floor, so
    # the first alert fires when the count reaches 5 (score 4.0 > 3.5).
    alerts = []
    for s in range(8):
        alerts += await engine.analyze_event(_flow(base + timedelta(minutes=3, seconds=s), dns="example.com"))
    kinds = [a["kind"] for a in alerts]
    assert kinds.count("dns_rate") == 1
    assert alerts[0]["observed"] == 5
    assert alerts[0]["score"] == 4.0
    assert alerts[0]["threshold"] == 3.5
    assert alerts[0]["baseline"]["scale_floor"] == 1.0
    # another burst in the same cooldown does not create another alert
    more = []
    for s in range(8):
        more += await engine.analyze_event(_flow(base + timedelta(minutes=3, seconds=30 + s), dns="example.com"))
    assert [a for a in more if a["kind"] == "dns_rate"] == []


async def test_rate_benign_uptick_does_not_alert_with_zero_mad_floor():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for m in range(3):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), dns="example.com"))
    # A second lookup in the same minute is benign: 2/min vs a 1/min baseline
    # must not produce a score-10 alert.
    for s in range(2):
        assert await engine.analyze_event(
            _flow(base + timedelta(minutes=3, seconds=s * 10), dns="example.com")
        ) == []


async def test_rate_out_of_order_event_does_not_rewind_state():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for m in range(3):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), dns="example.com"))
    state = next(h for h in rc.hashes.values() if "minute" in h)
    state_before = dict(state)
    hist_key = next(
        key for key, values in rc.lists.items()
        if values and all(isinstance(item, int) for item in values)
    )
    hist_before = list(rc.lists[hist_key])
    # Delayed event from minute 1 arrives after minute 2 closed.
    assert await engine.analyze_event(
        _flow(base + timedelta(minutes=1, seconds=30), dns="example.com")
    ) == []
    assert dict(state) == state_before
    assert rc.lists[hist_key] == hist_before


async def test_rate_long_gap_resets_baseline_instead_of_alerting():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for m in range(4):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), dns="example.com"))
    # 62 idle minutes are missing data, not zero traffic: baseline restarts.
    start = base + timedelta(minutes=66)
    alerts = []
    for s in range(8):
        alerts += await engine.analyze_event(
            _flow(start + timedelta(seconds=s), dns="example.com")
        )
    assert [a for a in alerts if a["kind"] == "dns_rate"] == []
    state = next(h for h in rc.hashes.values() if "minute" in h)
    assert int(state["count"]) == 8


async def test_rate_expired_state_resets_stale_history():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for m in range(4):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), dns="example.com"))
    state_key = next(k for k, h in rc.hashes.items() if "minute" in h)
    await rc.delete(state_key)
    alerts = []
    for s in range(8):
        alerts += await engine.analyze_event(_flow(
            base + timedelta(minutes=3, seconds=10 + s), dns="example.com"
        ))
    assert [a for a in alerts if a["kind"] == "dns_rate"] == []


async def test_rate_history_ignores_malformed_values():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for m in range(3):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), dns="example.com"))
    hist_key = next(
        key for key, values in rc.lists.items()
        if values and all(isinstance(item, int) for item in values)
    )
    rc.lists[hist_key].extend(["nan", "inf", "garbage", -4])
    alerts = []
    for s in range(8):
        alerts += await engine.analyze_event(
            _flow(base + timedelta(minutes=3, seconds=s), dns="example.com")
        )
    rate = [a for a in alerts if a["kind"] == "dns_rate"]
    assert len(rate) == 1
    assert rate[0]["baseline"]["samples"] == 3


async def test_rate_corrupt_count_resets_bucket_without_alert():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for m in range(3):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), dns="example.com"))
    state_key = next(k for k, h in rc.hashes.items() if "minute" in h)
    rc.hashes[state_key]["count"] = "corrupt"
    # Same-minute event repairs the owned bucket and starts a fresh baseline.
    assert await engine.analyze_event(
        _flow(base + timedelta(minutes=2, seconds=30), dns="example.com")
    ) == []
    assert int(rc.hashes[state_key]["count"]) == 1

    # A corrupt previous count across a short gap must not invent an anomaly.
    rc.hashes[state_key]["count"] = "corrupt"
    assert await engine.analyze_event(
        _flow(base + timedelta(minutes=3, seconds=10), dns="example.com")
    ) == []
    assert int(rc.hashes[state_key]["count"]) == 1


async def test_dns_flow_proto_without_qname_uses_dns_rate_bucket():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for m in range(3):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), proto="dns"))
    alerts = []
    for s in range(8):
        alerts += await engine.analyze_event(
            _flow(base + timedelta(minutes=3, seconds=s), proto="dns")
        )
    assert [a["kind"] for a in alerts] == ["dns_rate"]


async def test_malformed_event_does_not_raise():
    engine = UEBAEngine(client=FakeRedis())
    assert await engine.analyze_event(SimpleNamespace(timestamp=None)) == []
    assert await engine.analyze_event(SimpleNamespace(timestamp="not-a-date", event_type="PROCESS_CREATED")) == []
    assert await engine.analyze_event(SimpleNamespace(timestamp=datetime.now(timezone.utc), event_type="PROCESS_CREATED", process_name=None)) == []


async def test_anomalous_login_hour_is_not_learned_as_normal():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=2, cold_start_events=0, cooldown_s=60)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for i in range(2):
        await engine.analyze_event(SimpleNamespace(
            timestamp=base + timedelta(minutes=i), event_type="AUTH_LOGON",
            hostname="pc-01", user="bob", session_id="s1", process_name=None,
            event_id=f"warm-{i}",
        ))
    hist_key = next(k for k in rc.hashes if k.startswith("ueba:login:hour:"))
    before = dict(rc.hashes[hist_key])
    alerts = await engine.analyze_event(SimpleNamespace(
        timestamp=base.replace(hour=3), event_type="AUTH_LOGON",
        hostname="pc-02", user="bob", session_id="s2", process_name=None,
        event_id="odd-1",
    ))
    assert alerts and alerts[0]["kind"] == "unusual_login_hour"
    assert str(3) not in rc.hashes[hist_key] or rc.hashes[hist_key][str(3)] == before.get(str(3), 0)
    # A repeat in cooldown does not alert and still must not be learned.
    repeat = await engine.analyze_event(SimpleNamespace(
        timestamp=base.replace(hour=3, minute=1), event_type="AUTH_LOGON",
        hostname="pc-02", user="bob", session_id="s3", process_name=None,
        event_id="odd-2",
    ))
    assert repeat == []
    assert rc.hashes[hist_key] == before


async def test_flagged_rate_bucket_not_learned_on_close():
    rc = FakeRedis()
    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    for m in range(3):
        await engine.analyze_event(_flow(base + timedelta(minutes=m), dns="example.com"))
    alerts = []
    for s in range(8):
        alerts += await engine.analyze_event(
            _flow(base + timedelta(minutes=3, seconds=s), dns="example.com")
        )
    assert [a["kind"] for a in alerts] == ["dns_rate"]
    state_key = next(k for k in rc.hashes if k.startswith("ueba:rate:dns:") and k.endswith(":cur"))
    hist_key = next(k for k in rc.lists if k.startswith("ueba:rate:dns:") and k.endswith(":hist"))
    assert rc.hashes[state_key]["flagged"] == "1"
    before_history = list(rc.lists[hist_key])
    # Rollover to minute 4: closed anomalous bucket is not pushed to baseline.
    next_alerts = await engine.analyze_event(
        _flow(base + timedelta(minutes=4), dns="example.com")
    )
    assert next_alerts == []
    assert rc.lists[hist_key] == before_history
    assert rc.hashes[state_key]["flagged"] == "0"


async def test_ueba_dev_profile_downgrades_contextual_signal_but_keeps_alert():
    base = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    standard = UEBAEngine(client=FakeRedis(), min_samples=2, cold_start_events=1, cooldown_s=60)
    for i in range(2):
        await standard.analyze_event(_proc(base + timedelta(minutes=i), process="cmd.exe"))
    std_alerts = await standard.analyze_event(_proc(base + timedelta(minutes=3), process="new.exe"))
    assert std_alerts and std_alerts[0]["severity"] == "MEDIUM"

    dev = UEBAEngine(client=FakeRedis(), min_samples=2, cold_start_events=1, cooldown_s=60)
    for i in range(2):
        await dev.analyze_event(
            _proc(base + timedelta(minutes=i), process="cmd.exe"), detection_profile="dev",
        )
    dev_alerts = await dev.analyze_event(
        _proc(base + timedelta(minutes=3), process="new.exe"), detection_profile="dev",
    )
    assert len(dev_alerts) == 1
    alert = dev_alerts[0]
    assert alert["kind"] == "new_process"
    assert alert["severity"] == "LOW"
    assert alert["detection_profile"] == "dev"
    assert alert["profile_applied"] is True
    assert alert["original_severity"] == "MEDIUM"
    assert "dev profile" in alert["description"]
