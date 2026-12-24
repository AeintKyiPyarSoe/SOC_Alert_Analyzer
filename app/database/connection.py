import logging
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from app.config import settings

logger = logging.getLogger(__name__)

# Engine configuration
connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False, "timeout": 30.0}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    echo=False
)

if settings.DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        try:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()
        except Exception:
            pass

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

class Base(DeclarativeBase):
    pass

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db():
    from app.models.alert import Alert
    from app.models.incident import Incident, IncidentAlert
    Base.metadata.create_all(bind=engine)

    # Lightweight migration check for existing SQLite databases
    if settings.DATABASE_URL.startswith("sqlite"):
        try:
            with engine.begin() as conn:
                # Check columns in alerts table
                res = conn.execute(text("PRAGMA table_info(alerts)")).fetchall()
                existing_cols = {row[1] for row in res}
                
                if "is_valid_timestamp" not in existing_cols and len(existing_cols) > 0:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN is_valid_timestamp BOOLEAN DEFAULT 1"))
                    logger.info("Migrated SQLite: added column 'is_valid_timestamp' to alerts.")

                if "telemetry_origin" not in existing_cols and len(existing_cols) > 0:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN telemetry_origin VARCHAR(32) DEFAULT 'HISTORICAL_LOG'"))
                    logger.info("Migrated SQLite: added column 'telemetry_origin' to alerts.")

                if "occurrence_count" not in existing_cols and len(existing_cols) > 0:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN occurrence_count INTEGER NOT NULL DEFAULT 1"))
                    logger.info("Migrated SQLite: added column 'occurrence_count' to alerts.")

                if "first_seen" not in existing_cols and len(existing_cols) > 0:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN first_seen TIMESTAMP"))
                    conn.execute(text("UPDATE alerts SET first_seen = timestamp WHERE first_seen IS NULL"))
                    logger.info("Migrated SQLite: added column 'first_seen' to alerts.")

                if "last_seen" not in existing_cols and len(existing_cols) > 0:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN last_seen TIMESTAMP"))
                    conn.execute(text("UPDATE alerts SET last_seen = timestamp WHERE last_seen IS NULL"))
                    logger.info("Migrated SQLite: added column 'last_seen' to alerts.")

                # Check columns in incidents table
                res_inc = conn.execute(text("PRAGMA table_info(incidents)")).fetchall()
                existing_inc_cols = {row[1] for row in res_inc}
                if "correlation_key" not in existing_inc_cols and len(existing_inc_cols) > 0:
                    conn.execute(text("ALTER TABLE incidents ADD COLUMN correlation_key VARCHAR(128)"))
                    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_incidents_correlation_key ON incidents (correlation_key)"))
                    logger.info("Migrated SQLite: added column 'correlation_key' to incidents.")
        except Exception as e:
            logger.warning(f"SQLite schema upgrade failed: {e}")

    # create_all() never alters existing tables, so add later columns on every database engine
    existing = {c["name"] for c in inspect(engine).get_columns("alerts")}
    if "risk_factors" not in existing:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN risk_factors JSON"))
        logger.info("Migrated database: added column 'risk_factors' to alerts.")
