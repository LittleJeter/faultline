from collections.abc import Generator
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from app.config import settings


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class EnvironmentRecord(Base):
    __tablename__ = "environments"

    slug: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    source_kind: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(Text, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    snapshot_data: Mapped[dict] = mapped_column(JSON)
    original_snapshot_data: Mapped[dict] = mapped_column(JSON)
    patches_applied: Mapped[list] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class RuleToggle(Base):
    __tablename__ = "rule_toggles"

    rule_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ReplayRun(Base):
    __tablename__ = "replay_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    env_slug: Mapped[str] = mapped_column(String(64), index=True)
    path_id: Mapped[str] = mapped_column(String(32), index=True)
    coverage_state: Mapped[str] = mapped_column(String(32))
    detected_hops: Mapped[int] = mapped_column(Integer)
    silent_hops: Mapped[int] = mapped_column(Integer)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PrincipalReviewRecord(Base):
    __tablename__ = "principal_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    env_slug: Mapped[str] = mapped_column(String(64), index=True)
    principal_arn: Mapped[str] = mapped_column(String(256), index=True)
    archetype_override: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    decision: Mapped[str] = mapped_column(String(32), default="unreviewed")
    notes: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
