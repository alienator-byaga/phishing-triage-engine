"""Seeds a single test Tenant row and prints the raw API key to use with
curl/Swagger when testing locally. Run once after creating the schema."""
import asyncio
import sys

from app.core.security import hash_api_key
from app.database import AsyncSessionLocal
from app.models import MailProvider, Tenant

RAW_API_KEY = sys.argv[1] if len(sys.argv) > 1 else "test-local-dev-key-123"


async def seed() -> None:
    async with AsyncSessionLocal() as session:
        tenant = Tenant(
            name="Local Test Tenant",
            mail_provider=MailProvider.MICROSOFT_365,
            api_key_hash=hash_api_key(RAW_API_KEY),
            quarantine_only_mode=True,
            threshold_suspicious=40,
            threshold_malicious=75,
        )
        session.add(tenant)
        await session.commit()
        await session.refresh(tenant)
        print(f"Seeded tenant id: {tenant.id}")
        print(f"Use this header for requests: X-API-Key: {RAW_API_KEY}")


if __name__ == "__main__":
    asyncio.run(seed())
