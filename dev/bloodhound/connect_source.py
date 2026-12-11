"""Connect the LOCAL dev BloodHound CE to one customer as a directory source, and run its first pull (a silent
baseline). The api / worker containers must be on the mb2-bloodhound_default network
(docker network connect mb2-bloodhound_default <container>).

    docker compose exec -T -e BH_TOKEN_ID="$(cat secrets/bloodhound_token_id)" \
      -e BH_TOKEN_KEY="$(cat secrets/bloodhound_token_key)" \
      api python - --customer "<customer>" < dev/bloodhound/connect_source.py
"""
import argparse
import asyncio
import os

from sqlalchemy import select

from masterblaster.core.access import context_for
from masterblaster.core.config import load_settings
from masterblaster.core.db import make_engine, scoped_session
from masterblaster.core.models import AppUser, Scope
from masterblaster.core.secrets import SecretBox
from masterblaster.sources import service as sources
from masterblaster.sources.models import ScopeSource


async def main(customer: str, as_email: str) -> None:
    st = load_settings()
    engine = make_engine(st.database_url)
    box = SecretBox(st.encryption_keys)
    async with scoped_session(engine, all_scopes=True) as s:
        scope = await s.scalar(select(Scope).where(Scope.name == customer))
        user = await s.scalar(select(AppUser).where(AppUser.email == as_email))
        existing = await s.scalar(select(ScopeSource).where(ScopeSource.scope_id == scope.id,
                                                            ScopeSource.kind == "bloodhound_ce"))
    ctx = await context_for(engine, user)
    if existing is None:
        async with scoped_session(engine, all_scopes=True) as s:
            existing = await sources.add_source(s, box, ctx, scope.id, kind="bloodhound_ce", name="Local BloodHound CE",
                                                settings={"url": "http://bloodhound:8080",
                                                          "token_id": os.environ["BH_TOKEN_ID"],
                                                          "token_key": os.environ["BH_TOKEN_KEY"]})
        print("source added")
    res = await sources.run_source(engine, box, existing.id)
    print("error:", res.error)
    print({k: v for k, v in res.stats.items()})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--customer", required=True)
    ap.add_argument("--as", dest="as_email", default="soc-admin@example.com")
    a = ap.parse_args()
    asyncio.run(main(a.customer, a.as_email))
