"""Pytest fixtures providing isolated temporary SQLite database and FastAPI TestClient."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, build_engine, get_db
from app.core.seed import seed_default_policies
from app.main import create_app


@pytest.fixture()
def test_db_session(tmp_path):
    db_file = tmp_path / "test_cipheron.db"
    engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    with TestingSessionLocal() as session:
        seed_default_policies(session)
        yield session
    engine.dispose()


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "api_test.db"
    monkeypatch.setenv("CIPHERON_ENV", "test")
    monkeypatch.setenv("CIPHERON_DATABASE_URL", f"sqlite:///{db_file.as_posix()}")

    from app.core.config import get_settings
    from app.core.rate_limiter import rate_limiter

    get_settings.cache_clear()
    rate_limiter.reset()

    engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    with TestingSessionLocal() as db:
        seed_default_policies(db)

    app = create_app()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    engine.dispose()
    get_settings.cache_clear()
