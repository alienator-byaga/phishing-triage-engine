"""Dev-only schema bootstrap. Creates all tables directly from the ORM models.

This is a shortcut for local testing. For a real deployment, use Alembic
migrations instead (`alembic upgrade head`) so schema changes are tracked and
reversible -- see QUICKSTART.md.
"""
import asyncio

from app import models  # noqa: F401 -- import registers models on Base.metadata
from app.database import Base, engine


async def create_all() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    print("Schema created.")


if __name__ == "__main__":
    asyncio.run(create_all())
