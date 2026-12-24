"""
Alembic migrations must lead to the application's schema from an empty and from an application-created database.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def run(tmp_path, *args):
    env = dict(
        os.environ, DATABASE_URL=f"sqlite:///{(tmp_path / 'm.db').as_posix()}",
        DATA_DIR=str(tmp_path), SOC_IGNORE_DOTENV="true", ENVIRONMENT="development"
    )
    result = subprocess.run([sys.executable, *args], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout + result.stderr


@pytest.mark.parametrize("created_by_application", [False, True])
def test_migrations_reach_the_current_schema(tmp_path, created_by_application):
    if created_by_application:
        run(tmp_path, "-c", "from app.database.connection import init_db; init_db()")
    run(tmp_path, "-m", "alembic", "upgrade", "head")
    # Fails when the models and the migrated database differ
    assert "No new upgrade operations detected" in run(tmp_path, "-m", "alembic", "check")


def test_migrations_can_be_reverted_and_repeated(tmp_path):
    run(tmp_path, "-m", "alembic", "upgrade", "head")
    run(tmp_path, "-m", "alembic", "downgrade", "22cb4fb86bb9")
    run(tmp_path, "-m", "alembic", "upgrade", "head")
