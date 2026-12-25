"""A1: the scheduled retention purge runs once per deployment.

Lease semantics under test: holder runs and releases; a second
worker skips; Redis down runs anyway (explicit fallback), never a
silent skip. The purge itself is stubbed — the lease is the subject.
"""
import pytest
import redis.asyncio as redis_lib

from app.core import metrics as metrics_mod
from app.services import retention


class FakeRedis:
    def __init__(self, fail=False):
        self.store = {}
        self.fail = fail
        self.closed = False

    async def set(self, key, value, nx=False, ex=None):
        if self.fail:
            raise ConnectionError("redis down (fake)")
        if nx and key in self.store:
            return None
        self.store[key] = value
        return True

    async def eval(self, script, numkeys, key, token):
        if self.store.get(key) == token:
            del self.store[key]
            return 1
        return 0

    async def aclose(self):
        self.closed = True


class _FakeSessionCtx:
    async def __aenter__(self):
        return object()

    async def __aexit__(self, *exc):
        return False


@pytest.fixture
def purge_spy(monkeypatch):
    calls = []

    async def fake_purge(db, **kwargs):
        calls.append(kwargs)
        return {"purged": {}}

    monkeypatch.setattr(retention, "run_retention_purge", fake_purge)
    monkeypatch.setattr("app.database.connection.AsyncSessionLocal",
                        lambda: _FakeSessionCtx())
    return calls


@pytest.fixture
def inc_spy(monkeypatch):
    calls = []
    monkeypatch.setattr(metrics_mod, "inc",
                        lambda name, amount=1, labels="": calls.append((name, amount, labels)))
    return calls


def _install_redis(monkeypatch, fake):
    monkeypatch.setattr(redis_lib, "from_url", lambda *a, **k: fake)


@pytest.mark.asyncio
async def test_lease_holder_runs_and_releases(monkeypatch, purge_spy, inc_spy):
    fake = FakeRedis()
    _install_redis(monkeypatch, fake)
    outcome = await retention._scheduled_purge_once()
    assert outcome == "ran"
    assert len(purge_spy) == 1
    assert retention.RETENTION_LEASE_KEY not in fake.store  # released
    runs = [c for c in inc_spy if c[0] == "aegis_retention_runs_total"]
    assert len(runs) == 1 and 'outcome="ran"' in runs[0][2]


@pytest.mark.asyncio
async def test_second_worker_skips_without_purging(monkeypatch, purge_spy, inc_spy):
    fake = FakeRedis()
    fake.store[retention.RETENTION_LEASE_KEY] = "other-worker-token"
    _install_redis(monkeypatch, fake)
    outcome = await retention._scheduled_purge_once()
    assert outcome == "skipped"
    assert purge_spy == []
    runs = [c for c in inc_spy if c[0] == "aegis_retention_runs_total"]
    assert len(runs) == 1 and 'outcome="skipped"' in runs[0][2]
    # The other worker's lease is untouched.
    assert fake.store[retention.RETENTION_LEASE_KEY] == "other-worker-token"


@pytest.mark.asyncio
async def test_redis_down_runs_anyway_as_fallback(monkeypatch, purge_spy, inc_spy):
    fake = FakeRedis(fail=True)
    _install_redis(monkeypatch, fake)
    outcome = await retention._scheduled_purge_once()
    assert outcome == "fallback"
    assert len(purge_spy) == 1  # explicit degradation, never a silent skip
    runs = [c for c in inc_spy if c[0] == "aegis_retention_runs_total"]
    assert len(runs) == 1 and 'outcome="fallback"' in runs[0][2]


@pytest.mark.asyncio
async def test_unverified_backup_skip_is_not_reported_as_ran(monkeypatch, inc_spy):
    fake = FakeRedis()
    _install_redis(monkeypatch, fake)
    calls = []

    async def fake_purge(db, **kwargs):
        calls.append(kwargs)
        return {"error": "Backup directory not available: /missing", "dry_run": True}

    monkeypatch.setattr(retention, "run_retention_purge", fake_purge)
    monkeypatch.setattr("app.database.connection.AsyncSessionLocal",
                        lambda: _FakeSessionCtx())
    outcome = await retention._scheduled_purge_once()
    assert outcome == "skipped"
    assert len(calls) == 1
    runs = [c for c in inc_spy if c[0] == "aegis_retention_runs_total"]
    assert len(runs) == 1 and 'outcome="skipped"' in runs[0][2]
