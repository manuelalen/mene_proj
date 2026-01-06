import argparse
import asyncio
import os
import asyncpg
from dotenv import load_dotenv
from .auth import hash_password


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--display-name", default=None)
    args = parser.parse_args()

    load_dotenv()
    dsn = os.getenv("SUPABASE_PG_DSN", "").strip()
    if not dsn:
        raise RuntimeError("Falta SUPABASE_PG_DSN en .env")

    # Con pooler PgBouncer => statement_cache_size=0
    con = await asyncpg.connect(dsn=dsn, statement_cache_size=0)
    try:
        q = """
        insert into prd_meneitos.app_users (email, password_hash, display_name)
        values ($1, $2, $3)
        on conflict (email) do nothing
        """
        await con.execute(q, args.email, hash_password(args.password), args.display_name)
    finally:
        await con.close()

    print("Usuario creado (o ya existía).")


if __name__ == "__main__":
    asyncio.run(main())
