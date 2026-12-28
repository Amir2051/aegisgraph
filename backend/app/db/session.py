"""Async engine factory: SQLite (WAL, IMMEDIATE transactions) or PostgreSQL.

SQLite notes
------------
* ``journal_mode=WAL`` lets readers proceed while one writer commits.
* Every transaction starts with ``BEGIN IMMEDIATE`` so the write lock is taken
  *before* any read inside the transaction. That makes read-modify-write
  sequences (audit-chain append, intent claim) serializable across processes
  (orchestrator + gateway container share the DB file) without app-level locks.
* ``busy_timeout`` turns lock contention into waiting instead of errors.

PostgreSQL works unchanged (``postgresql+asyncpg://...``); dialect-specific
paths (``FOR UPDATE SKIP LOCKED``, advisory locks) are selected at runtime.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.db.models import Base


class Database:
    def __init__(self, url: str, echo: bool = False):
        self.url = url
        self.is_sqlite = url.startswith("sqlite")
        kwargs: dict = {"echo": echo}
        if self.is_sqlite:
            kwargs["connect_args"] = {"timeout": 30}
        self.engine: AsyncEngine = create_async_engine(url, **kwargs)
        if self.is_sqlite:
            self._install_sqlite_pragmas()
        self.sessionmaker = async_sessionmaker(self.engine, expire_on_commit=False)

    def _install_sqlite_pragmas(self) -> None:
        sync_engine = self.engine.sync_engine

        @event.listens_for(sync_engine, "connect")
        def _on_connect(dbapi_conn, _record):  # pragma: no cover - trivial
            # Disable the driver's implicit BEGIN so we control it below.
            dbapi_conn.isolation_level = None
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.close()

        @event.listens_for(sync_engine, "begin")
        def _on_begin(conn):  # pragma: no cover - trivial
            conn.exec_driver_sql("BEGIN IMMEDIATE")

    async def create_all(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """A unit of work: commits on success, rolls back on error."""
        async with self.sessionmaker() as s:
            try:
                yield s
                await s.commit()
            except BaseException:
                await s.rollback()
                raise

    async def dispose(self) -> None:
        await self.engine.dispose()
