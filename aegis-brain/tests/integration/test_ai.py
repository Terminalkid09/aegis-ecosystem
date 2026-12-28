from httpx import AsyncClient
from unittest.mock import patch
from sqlalchemy import select
from app.database.models import AIThread, AIMessage


class TestAI:
    @patch("app.services.ai_service.generate_chat_response")
    async def test_chat_success(self, mock_generate, client: AsyncClient, user_auth_headers, db_session, test_user):
        mock_generate.return_value = {
            "answer": "AI response about security",
            "model_used": "llama3",
            "model": "llama3"
        }

        response = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
            "prompt": "How to secure a Linux server?",
            "model": "llama3"
        })
        assert response.status_code == 200
        data = response.json()
        assert "answer" in data
        assert data["answer"] == "AI response about security"
        assert "thread_id" in data

        mock_generate.assert_called_once()

    @patch("app.services.ai_service.generate_chat_response")
    async def test_chat_creates_thread(self, mock_generate, client: AsyncClient, user_auth_headers, db_session, test_user):
        mock_generate.return_value = {"answer": "Response", "model_used": "llama3"}

        response = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
            "prompt": "First message",
            "title": "Security Chat"
        })
        assert response.status_code == 200
        data = response.json()
        thread_id = data["thread_id"]

        from sqlalchemy import select
        result = await db_session.execute(select(AIThread).where(AIThread.id == thread_id))
        thread = result.scalar_one()
        assert thread.title == "Security Chat"
        assert thread.user_id == test_user.id

    async def test_chat_prompt_too_long(self, client: AsyncClient, user_auth_headers):
        long_prompt = "x" * 8001
        response = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
            "prompt": long_prompt
        })
        assert response.status_code == 422

    @patch("app.services.ai_service.generate_chat_response")
    async def test_chat_rate_limit(self, mock_generate, client: AsyncClient, user_auth_headers):
        mock_generate.return_value = {"answer": "Response", "model_used": "llama3"}

        for i in range(25):
            response = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
                "prompt": f"Question {i}"
            })
            if response.status_code == 429:
                break
        assert response.status_code == 429

    async def test_list_threads_empty(self, client: AsyncClient, user_auth_headers):
        response = await client.get("/api/v1/ai/threads", headers=user_auth_headers)
        assert response.status_code == 200
        assert response.json() == []

    async def test_list_threads(self, client: AsyncClient, user_auth_headers, db_session, test_user):
        thread = AIThread(user_id=test_user.id, title="Test Thread")
        db_session.add(thread)
        await db_session.commit()

        response = await client.get("/api/v1/ai/threads", headers=user_auth_headers)
        assert response.status_code == 200
        data = response.json()
        assert len(data) == 1
        assert data[0]["title"] == "Test Thread"

    async def test_get_thread_messages(self, client: AsyncClient, user_auth_headers, db_session, test_user):
        thread = AIThread(user_id=test_user.id, title="Thread with messages")
        db_session.add(thread)
        await db_session.flush()

        db_session.add(AIMessage(
            thread_id=thread.id, user_id=test_user.id,
            role="user", content="Hello", model="llama3"
        ))
        db_session.add(AIMessage(
            thread_id=thread.id, user_id=test_user.id,
            role="ai", content="Hi there!", model="llama3"
        ))
        await db_session.commit()

        response = await client.get(f"/api/v1/ai/threads/{thread.id}/messages", headers=user_auth_headers)
        assert response.status_code == 200
        data = response.json()
        assert len(data) == 2
        assert data[0]["role"] == "user"
        assert data[1]["role"] == "ai"

    async def test_get_nonexistent_thread(self, client: AsyncClient, user_auth_headers):
        response = await client.get("/api/v1/ai/threads/99999/messages", headers=user_auth_headers)
        assert response.status_code == 404

    @patch("app.services.ai_service.generate_chat_response")
    async def test_chat_persists_and_returns_citations(self, mock_generate, client: AsyncClient, user_auth_headers, db_session):
        citation = {"ref": "A1", "kind": "alert", "id": "12", "label": "High alert",
                    "source": "aegis", "cited": True}
        mock_generate.return_value = {
            "answer": "Alert 12 is high severity [A1].", "model_used": "test",
            "provider": "ollama", "citations": [citation], "context_redacted": False,
        }
        response = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
            "prompt": "Explain alert 12",
        })
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["citations"][0]["ref"] == "A1"
        assert data["context"]["included"] is True

        messages = await client.get(
            f"/api/v1/ai/threads/{data['thread_id']}/messages", headers=user_auth_headers
        )
        assert messages.status_code == 200
        assistant = messages.json()[-1]
        assert assistant["role"] == "ai"
        assert assistant["citations"][0]["ref"] == "A1"
        assert assistant["context"]["scope"] in ("summary", "full")

        from sqlalchemy import select
        result = await db_session.execute(
            select(AIMessage).where(AIMessage.role == "ai").order_by(AIMessage.id.desc())
        )
        stored = result.scalars().first()
        assert stored.citations["items"][0]["ref"] == "A1"

    @patch("app.services.ai_service.generate_chat_response")
    async def test_chat_cloud_consent_error_is_409_and_persists_nothing(
        self, mock_generate, client: AsyncClient, user_auth_headers, db_session, test_user
    ):
        mock_generate.return_value = {
            "error": "ai_cloud_context_requires_optin",
            "message": "Explicit opt-in required",
            "requires_cloud_consent": True,
        }
        response = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
            "prompt": "Summarize today", "allow_cloud_context": False,
        })
        assert response.status_code == 409
        assert response.json()["detail"]["requires_cloud_consent"] is True
        threads = (await db_session.execute(
            select(AIThread).where(AIThread.user_id == test_user.id)
        )).scalars().all()
        messages = (await db_session.execute(
            select(AIMessage).where(AIMessage.user_id == test_user.id)
        )).scalars().all()
        assert threads == []
        assert messages == []

    @patch("app.services.ai_service.generate_chat_response")
    async def test_chat_provider_error_persists_nothing_and_keeps_existing_thread(
        self, mock_generate, client: AsyncClient, user_auth_headers, db_session, test_user
    ):
        mock_generate.return_value = {"error": "request_exception", "message": "provider down"}
        response = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
            "prompt": "New investigation",
        })
        assert response.status_code == 502
        assert (await db_session.execute(
            select(AIThread).where(AIThread.user_id == test_user.id)
        )).scalars().all() == []
        assert (await db_session.execute(
            select(AIMessage).where(AIMessage.user_id == test_user.id)
        )).scalars().all() == []

        existing = AIThread(user_id=test_user.id, title="Existing")
        db_session.add(existing)
        await db_session.commit()
        await db_session.refresh(existing)
        failed = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
            "prompt": "Follow up", "thread_id": existing.id,
        })
        assert failed.status_code == 502
        assert (await db_session.execute(
            select(AIMessage).where(AIMessage.thread_id == existing.id)
        )).scalars().all() == []

    @patch("app.services.ai_service.generate_chat_response")
    async def test_chat_other_users_thread_is_404_without_provider_call(
        self, mock_generate, client: AsyncClient, user_auth_headers, db_session
    ):
        from app.database.models import User
        from app.core.security import hash_password
        other = User(
            username="other-ai", email="other-ai@example.com",
            password_hash=hash_password("otherpass123"), role="user", active=True,
        )
        db_session.add(other)
        await db_session.commit()
        await db_session.refresh(other)
        foreign = AIThread(user_id=other.id, title="Private")
        db_session.add(foreign)
        await db_session.commit()
        await db_session.refresh(foreign)

        response = await client.post("/api/v1/ai/chat", headers=user_auth_headers, json={
            "prompt": "Show hidden context", "thread_id": foreign.id,
        })
        assert response.status_code == 404
        mock_generate.assert_not_called()
        assert (await db_session.execute(
            select(AIMessage).where(AIMessage.thread_id == foreign.id)
        )).scalars().all() == []