from sqlalchemy import Column, String, Integer, DateTime, Boolean, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from sqlalchemy import create_engine
import enum
from datetime import datetime

DATABASE_URL = "sqlite:///./aegis.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class APIStatus(str, enum.Enum):
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    ORPHANED = "orphaned"
    ZOMBIE = "zombie"
    SHADOW = "shadow"

class APIEndpointModel(Base):
    __tablename__ = "api_inventory"

    id = Column(String, primary_key=True, index=True)
    path = Column(String, index=True)
    method = Column(String)
    status = Column(String)  # Store as string for flexibility
    last_active = Column(DateTime, default=datetime.utcnow)
    discovered_at = Column(DateTime, default=datetime.utcnow)
    is_documented = Column(Boolean, default=False)
    score = Column(Integer, default=100)
    grade = Column(String, default="A")
    owner = Column(String, default="Unknown")


class ScanHistoryModel(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, unique=True, index=True, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    endpoint_count = Column(Integer, default=0)
    active_count = Column(Integer, default=0)
    zombie_count = Column(Integer, default=0)
    shadow_count = Column(Integer, default=0)
    orphaned_count = Column(Integer, default=0)


class AuditLogModel(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    action = Column(String, index=True, nullable=False)
    actor = Column(String, nullable=False, default="system")
    role = Column(String, nullable=False, default="system")
    target = Column(String, nullable=True)
    outcome = Column(String, nullable=False, default="success")
    details = Column(Text, nullable=True)

def init_db():
    Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
