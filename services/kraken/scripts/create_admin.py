"""
Create a Kraken administrator.

Normal first run: generate a one-time token and create the admin from the UI:
    python scripts/create_admin.py --setup-token [--ttl-minutes 30]

Automation / legacy:
    python scripts/create_admin.py <username> <password>
"""
import asyncio
import hashlib
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import func, select, update
from app.db.session import AsyncSessionLocal, init_db
from app.models.models import User, SetupToken
from app.core.security import hash_password
from app.core.config import settings


async def create_setup_token(ttl_minutes: int) -> int:
    if ttl_minutes < 5 or ttl_minutes > 240:
        print("TTL must be between 5 and 240 minutes.")
        return 1
    await init_db()
    async with AsyncSessionLocal() as db:
        admins = await db.scalar(
            select(func.count(User.id)).where(User.is_admin == True, User.is_active == True)
        )
        if int(admins or 0) > 0:
            print("An active admin already exists; first-run setup is not available.")
            return 1
        now = datetime.now(timezone.utc)
        token = secrets.token_urlsafe(32)
        await db.execute(
            update(SetupToken).where(SetupToken.used_at.is_(None)).values(used_at=now)
        )
        db.add(SetupToken(
            token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            expires_at=now + timedelta(minutes=ttl_minutes),
        ))
        await db.commit()
        base = (settings.PUBLIC_BASE_PATH or "").rstrip("/") or "/"
        print(f"Open Kraken: {base}")
        print(f"One-time setup token: {token}")
        print(f"Valid for {ttl_minutes} minutes; it can be used once.")
        return 0


async def create_admin(username: str, password: str):
    if len(password) < 8:
        print("❌ Password must be at least 8 characters.")
        sys.exit(1)
    await init_db()
    async with AsyncSessionLocal() as db:
        exists = await db.scalar(select(User).where(User.username == username))
        if exists:
            print(f"❌ User '{username}' already exists.")
            return
        user = User(
            username=username,
            hashed_password=hash_password(password),
            is_active=True,
            is_admin=True,
        )
        db.add(user)
        await db.commit()
        print(f"✅ Admin user '{username}' created successfully.")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--setup-token":
        ttl = 30
        if "--ttl-minutes" in sys.argv:
            ttl = int(sys.argv[sys.argv.index("--ttl-minutes") + 1])
        sys.exit(asyncio.run(create_setup_token(ttl)))
    if len(sys.argv) != 3:
        print("Usage: python scripts/create_admin.py --setup-token [--ttl-minutes 30]")
        print("   or: python scripts/create_admin.py <username> <password>")
        sys.exit(1)
    asyncio.run(create_admin(sys.argv[1], sys.argv[2]))
