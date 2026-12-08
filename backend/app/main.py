from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect, text

from app.api.v1.router import api_v1_router
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, logger
from app.database.base import Base
from app.database.seed import seed_initial_database
from app.database.session import SessionLocal, engine
import app.models  # noqa: F401  Ensure all ORM models are registered on Base.metadata


def _ensure_column_migrations() -> None:
    """Safely add newly introduced nullable/defaulted columns on existing SQLite DBs."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())

    alter_statements = []
    if "extracted_indicators" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("extracted_indicators")}
        if "extraction_method" not in cols:
            alter_statements.append(
                "ALTER TABLE extracted_indicators ADD COLUMN extraction_method VARCHAR(64) NOT NULL DEFAULT 'manual_or_seed'"
            )
        if "source_context" not in cols:
            alter_statements.append(
                "ALTER TABLE extracted_indicators ADD COLUMN source_context VARCHAR(300) NOT NULL DEFAULT ''"
            )
        if "normalized_hash" not in cols:
            alter_statements.append(
                "ALTER TABLE extracted_indicators ADD COLUMN normalized_hash VARCHAR(64) NOT NULL DEFAULT ''"
            )

    if "ai_agent_execution_logs" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("ai_agent_execution_logs")}
        if "agent_id" not in cols:
            alter_statements.append(
                "ALTER TABLE ai_agent_execution_logs ADD COLUMN agent_id VARCHAR(32) NOT NULL DEFAULT 'agent-unknown'"
            )
        if "complaint_id" not in cols:
            alter_statements.append(
                "ALTER TABLE ai_agent_execution_logs ADD COLUMN complaint_id INTEGER NULL"
            )
        if "execution_mode" not in cols:
            alter_statements.append(
                "ALTER TABLE ai_agent_execution_logs ADD COLUMN execution_mode VARCHAR(48) NOT NULL DEFAULT 'standby'"
            )
        if "started_at" not in cols:
            alter_statements.append(
                "ALTER TABLE ai_agent_execution_logs ADD COLUMN started_at DATETIME NULL"
            )
        if "completed_at" not in cols:
            alter_statements.append(
                "ALTER TABLE ai_agent_execution_logs ADD COLUMN completed_at DATETIME NULL"
            )
        if "workflow_trace_json" not in cols:
            alter_statements.append(
                "ALTER TABLE ai_agent_execution_logs ADD COLUMN workflow_trace_json TEXT NOT NULL DEFAULT '[]'"
            )

    if "complaint_analysis_results" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("complaint_analysis_results")}
        if "rule_match_strength" not in cols:
            alter_statements.append(
                "ALTER TABLE complaint_analysis_results ADD COLUMN rule_match_strength FLOAT NULL"
            )
        if "rule_strength_label" not in cols:
            alter_statements.append(
                "ALTER TABLE complaint_analysis_results ADD COLUMN rule_strength_label VARCHAR(80) NOT NULL DEFAULT 'Unmatched'"
            )
        if "is_calibrated_confidence" not in cols:
            alter_statements.append(
                "ALTER TABLE complaint_analysis_results ADD COLUMN is_calibrated_confidence BOOLEAN NOT NULL DEFAULT 0"
            )
        if "workflow_trace_json" not in cols:
            alter_statements.append(
                "ALTER TABLE complaint_analysis_results ADD COLUMN workflow_trace_json TEXT NOT NULL DEFAULT '[]'"
            )

    if "threat_intelligence_analyses" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("threat_intelligence_analyses")}
        if "normalized_indicators_json" not in cols:
            alter_statements.append(
                "ALTER TABLE threat_intelligence_analyses ADD COLUMN normalized_indicators_json TEXT NOT NULL DEFAULT '[]'"
            )

    if alter_statements:
        with engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def init_database() -> None:
    """Create database tables if missing, sync additive columns, and seed initial records."""
    Base.metadata.create_all(bind=engine)
    _ensure_column_migrations()
    db = SessionLocal()
    try:
        seed_initial_database(db)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    init_database()
    logger.info(
        "Backend startup complete",
        extra={"extra_data": {"environment": settings.environment, "version": settings.app_version}},
    )
    yield
    logger.info("Backend shutdown complete")


def create_application() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="Tamil Nadu Police Cyber Crime Intelligence Platform — Backend Foundation",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)
    app.include_router(api_v1_router, prefix=settings.api_v1_prefix)
    return app


app = create_application()
