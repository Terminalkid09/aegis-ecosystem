"""The re-point workflow must lock rows to serialize concurrent admins."""
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1 import repoint


class _Result:
    def __init__(self, row):
        self._row = row

    def scalars(self):
        return self

    def first(self):
        return self._row


class _FakeSession:
    def __init__(self, row):
        self.row = row
        self.statement = None

    async def execute(self, statement):
        self.statement = statement
        return _Result(self.row)


@pytest.mark.asyncio
async def test_load_request_for_update_uses_row_lock():
    row = SimpleNamespace(id=7)
    db = _FakeSession(row)
    assert await repoint._load_request_for_update(db, 7) is row
    assert db.statement._for_update_arg is not None


@pytest.mark.asyncio
async def test_load_request_for_update_returns_404_when_missing():
    db = _FakeSession(None)
    with pytest.raises(HTTPException) as exc:
        await repoint._load_request_for_update(db, 99)
    assert exc.value.status_code == 404
    assert db.statement._for_update_arg is not None


@pytest.mark.asyncio
async def test_load_agent_for_update_locks_agent_row():
    agent = SimpleNamespace(agent_id=uuid4())
    db = _FakeSession(agent)
    assert await repoint._load_agent(db, str(agent.agent_id), for_update=True) is agent
    assert db.statement._for_update_arg is not None
