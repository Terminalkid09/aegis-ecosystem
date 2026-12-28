from urllib.parse import quote
from app.core.config import settings


async def set_with_expiry(client, key: str, value: str, ttl: int):
    """Imposta una chiave con TTL usando `SET EX` (redis-py non deprecato).

    I fake dei test possono esporre solo `setex`: in quel caso si ricade su
    quel metodo senza fallire.
    """
    setter = getattr(client, "set", None)
    if callable(setter):
        try:
            return await setter(key, value, ex=ttl)
        except TypeError:
            pass
    return await client.setex(key, ttl, value)


def get_redis_url() -> str:
    redis_url = settings.REDIS_URL
    if settings.REDIS_PASSWORD and "redis://" in redis_url and "@" not in redis_url:
        encoded_password = quote(settings.REDIS_PASSWORD, safe='')
        redis_url = redis_url.replace("redis://", f"redis://:{encoded_password}@")
    return redis_url
