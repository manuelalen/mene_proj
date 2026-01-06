import os
import asyncpg

_pool: asyncpg.Pool | None = None

def dsn() -> str:
    d = os.getenv("SUPABASE_PG_DSN", "").strip()
    if not d:
        raise RuntimeError("Falta SUPABASE_PG_DSN en .env")
    return d

async def init_db_pool():
    """
    FIX Supabase PgBouncer pooler:
    statement_cache_size=0 evita el error de prepared statements.
    """
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(
            dsn=dsn(),
            min_size=1,
            max_size=10,
            statement_cache_size=0,
        )

def pool() -> asyncpg.Pool:
    if _pool is None:
        raise RuntimeError("DB pool no inicializado. ¿Falta startup?")
    return _pool
