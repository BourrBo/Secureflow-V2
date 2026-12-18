"""End-to-end local Supabase authentication, source-backed schema and scanner triage."""

import hashlib
import json
import os
import re
import secrets
import subprocess
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import pytest


@pytest.fixture
def sealed_feed(tmp_path, monkeypatch):
    def configure(prefix, purpose, records, *, issued_at=None, expires_at=None):
        now = issued_at or datetime.now(UTC)
        path = tmp_path / f"{purpose}.json"
        payload = json.dumps(
            {
                "schema_version": "1.0",
                "purpose": purpose,
                "records": records,
                "issued_at": now.isoformat(),
                "expires_at": (expires_at or now + timedelta(hours=2)).isoformat(),
            }
        ).encode()
        path.write_bytes(payload)
        monkeypatch.setenv(prefix, str(path))
        monkeypatch.setenv(f"{prefix}_SHA256", hashlib.sha256(payload).hexdigest())
        return path

    return configure


@pytest.fixture
def closure_database():
    if os.getenv("P2_CLOSURE_SCHEMA") != "true":
        pytest.skip("Requires an explicitly provisioned disposable migration stack")
    name = os.getenv("P2_TEST_DB_CONTAINER", "")
    url = urlsplit(os.getenv("DATABASE_URL", ""))
    if (
        not re.fullmatch(r"supabase_db_[a-z0-9][a-z0-9-]{2,70}", name)
        or url.hostname not in {"127.0.0.1", "localhost"}
        or url.port is None
        or url.path != "/postgres"
    ):
        pytest.fail("The migrated tests require explicit disposable DB coordinates")
    check = subprocess.run(
        ["docker", "port", name, "5432/tcp"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if check.returncode or not any(
        address.rpartition(":")[2] == str(url.port)
        for address in check.stdout.splitlines()
    ):
        pytest.fail(
            "The disposable database port does not match the selected container"
        )
    return name


@pytest.fixture
def local_supabase_accounts():
    service_role = os.getenv("P2_LOCAL_SUPABASE_SERVICE_ROLE")
    if not service_role:
        pytest.skip("Start the isolated local Supabase integration test runner")
    url = os.environ["SUPABASE_URL"]
    database_url = os.environ["DATABASE_URL"]
    if (urlsplit(url).hostname, urlsplit(database_url).hostname) not in {
        ("127.0.0.1", "127.0.0.1"),
        ("localhost", "localhost"),
        ("127.0.0.1", "localhost"),
        ("localhost", "127.0.0.1"),
    }:
        pytest.fail("Integration test endpoints must be local")
    accounts = []
    with httpx.Client(base_url=f"{url}/auth/v1", timeout=10) as client:
        admin = {"apikey": service_role, "Authorization": f"Bearer {service_role}"}
        try:
            for _ in range(2):
                email = f"p2-{uuid4().hex}@secureflow-test.example"
                password = secrets.token_urlsafe(24)
                response = client.post(
                    "/admin/users",
                    headers=admin,
                    json={
                        "email": email,
                        "password": password,
                        "email_confirm": True,
                    },
                )
                if response.status_code not in {200, 201}:
                    pytest.fail(
                        f"Local Auth user creation returned HTTP {response.status_code}"
                    )
                user_id = response.json()["id"]
                accounts.append((user_id, {}))
                response = client.post(
                    "/token?grant_type=password",
                    headers={
                        "apikey": os.environ["SUPABASE_ANON_KEY"],
                    },
                    json={"email": email, "password": password},
                )
                if response.status_code != 200:
                    pytest.fail(
                        f"Local Auth password grant returned HTTP {response.status_code}"
                    )
                accounts[-1] = (
                    user_id,
                    {"Authorization": f"Bearer {response.json()['access_token']}"},
                )
            yield accounts
        finally:
            for user_id, _ in accounts:
                client.delete(f"/admin/users/{user_id}", headers=admin)
