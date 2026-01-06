import os
import secrets
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from fastapi import Request
from .db import pool

pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

COOKIE_NAME = "meneitos_session"


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def session_days() -> int:
    try:
        return int(os.getenv("SESSION_DAYS", "30"))
    except ValueError:
        return 30


async def create_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(days=session_days())

    q = """
    insert into prd_meneitos.app_sessions (user_id, session_token, expires_at)
    values ($1, $2, $3)
    """
    async with pool().acquire() as con:
        await con.execute(q, user_id, token, expires)

    return token


async def revoke_session(token: str):
    q = """
    update prd_meneitos.app_sessions
    set revoked_at = now()
    where session_token = $1 and revoked_at is null
    """
    async with pool().acquire() as con:
        await con.execute(q, token)


async def get_current_user(request: Request):
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None

    q = """
    select u.id, u.email, u.display_name
    from prd_meneitos.app_sessions s
    join prd_meneitos.app_users u on u.id = s.user_id
    where s.session_token = $1
      and s.revoked_at is null
      and s.expires_at > now()
      and u.is_active = true
    """
    async with pool().acquire() as con:
        row = await con.fetchrow(q, token)

    return dict(row) if row else None
