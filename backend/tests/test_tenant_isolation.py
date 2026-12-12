import io
import sqlite3
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from fastapi import Request

from fastapi.testclient import TestClient

from backend.app.auth import AuthenticatedUser, get_current_user
from backend.app.main import app
from backend.ml.copilot.config import CopilotConfig
from backend.ml.copilot.provider import MockLLMProvider
from backend.ml.copilot.service import CopilotService


def test_two_authenticated_subjects_are_isolated_across_investigation_paths(
    test_db_environment, monkeypatch
):
    monkeypatch.setenv("SENTINEL_DATA_ISOLATION_MODE", "tenant")
    monkeypatch.setenv("SENTINEL_TENANT_DB_DIR", str(__import__("pathlib").Path(test_db_environment).parent / "tenants"))
    monkeypatch.setattr(
        "backend.app.main.default_copilot_service",
        CopilotService(CopilotConfig(api_key="test"), provider=MockLLMProvider()),
    )
    permissions = frozenset({
        "ingest:write", "events:read", "detection:run", "alerts:read",
        "alerts:manage", "incidents:read", "incidents:write", "graph:read",
        "graph:write", "copilot:query", "reports:read", "reports:write",
    })
    current = {"subject": "auth0|tenant-a"}
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        current["subject"], permissions
    )

    def switch(subject):
        current["subject"] = subject

    client = TestClient(app)
    csv_a = (
        "event_id,timestamp,source,event_type,user_id,ip_address,action,risk_score,severity\n"
        "evt-tenant-a,2026-01-01T12:00:00Z,auth,login,user-a,198.51.100.1,FAILED,90,HIGH\n"
    )
    csv_b = csv_a.replace("tenant-a", "tenant-b").replace("user-a", "user-b").replace("198.51.100.1", "198.51.100.2")
    assert client.post("/ingest", files={"file": ("a.csv", io.BytesIO(csv_a.encode()), "text/csv")}).status_code == 201
    switch("auth0|tenant-b")
    assert client.post("/ingest", files={"file": ("b.csv", io.BytesIO(csv_b.encode()), "text/csv")}).status_code == 201

    switch("auth0|tenant-a")
    assert [item["event_id"] for item in client.get("/events").json()] == ["evt-tenant-a"]
    assert client.get("/events").json()[0]["user_id"] == "user-a"
    assert client.post("/detect", json={"event_ids": ["evt-tenant-a"]}).status_code == 200
    correlation = client.post("/alerts/correlate", json={"event_ids": ["evt-tenant-a"]})
    assert correlation.status_code == 200
    alert_id = correlation.json()["alerts"][0]["alert_id"]
    created = client.post(
        "/incidents", json={"title": "Tenant A case", "alert_ids": [alert_id]}
    )
    assert created.status_code == 201
    incident_id = created.json()["incident"]["incident_id"]
    report = client.post(f"/reports/generate/incident/{incident_id}")
    assert report.status_code == 200
    report_id = report.json()["report_id"]
    assert client.get("/graph/entity/user-b").json()["found"] is False
    copilot = client.post("/copilot/query", json={"query": "Tell me about user-b and evt-tenant-b"})
    assert copilot.status_code == 200
    assert copilot.json()["context_status"] == "INSUFFICIENT_CONTEXT"
    switch("auth0|tenant-b")
    assert client.get(f"/alerts/{alert_id}").status_code == 404
    assert client.patch(f"/alerts/{alert_id}/status", json={"status": "CLOSED"}).status_code == 404
    assert client.get(f"/incidents/{incident_id}").status_code == 404
    assert client.patch(f"/incidents/{incident_id}", json={"title": "stolen"}).status_code == 404
    assert client.get(f"/reports/{report_id}").status_code == 404
    assert client.get(f"/reports/{report_id}/download").status_code == 404

    assert [item["event_id"] for item in client.get("/events").json()] == ["evt-tenant-b"]
    assert client.get("/graph/entity/user-a").json()["found"] is False

    app.dependency_overrides.clear()


def test_tenant_database_binding_rejects_substitution_and_missing_metadata(
    test_db_environment, monkeypatch
):
    monkeypatch.setenv("SENTINEL_DATA_ISOLATION_MODE", "tenant")
    tenant_root = Path(test_db_environment).parent / "tenants"
    monkeypatch.setenv("SENTINEL_TENANT_DB_DIR", str(tenant_root))
    from backend.app.database import bind_tenant_database, get_scoped_db_path

    first_path = get_scoped_db_path("auth0|first")
    bind_tenant_database(first_path, "auth0|first")
    try:
        bind_tenant_database(first_path, "auth0|second")
        assert False, "subject substitution must be rejected"
    except ValueError as exc:
        assert "binding" in str(exc)

    unbound_path = get_scoped_db_path("auth0|unbound")
    Path(unbound_path).parent.mkdir(parents=True, exist_ok=True)
    sqlite3.connect(unbound_path).close()
    try:
        bind_tenant_database(unbound_path, "auth0|unbound")
        assert False, "pre-existing unbound databases must be rejected"
    except ValueError as exc:
        assert "no subject binding" in str(exc)


def test_subjects_cannot_control_tenant_database_paths_or_collide_easily(
    test_db_environment, monkeypatch
):
    monkeypatch.setenv("SENTINEL_DATA_ISOLATION_MODE", "tenant")
    root = Path(test_db_environment).parent / "tenant-root"
    monkeypatch.setenv("SENTINEL_TENANT_DB_DIR", str(root))
    from backend.app.database import get_scoped_db_path

    traversal_subject = "../../outside/tenant?name=evil"
    first = Path(get_scoped_db_path(traversal_subject))
    second = Path(get_scoped_db_path("auth0|ordinary-user"))
    assert first.parent == root
    assert second.parent == root
    assert first.name.startswith("tenant-") and first.suffix == ".db"
    assert second.name.startswith("tenant-") and second.suffix == ".db"
    assert first != second


def test_simultaneous_authenticated_tenant_requests_remain_isolated(
    test_db_environment, monkeypatch
):
    monkeypatch.setenv("SENTINEL_DATA_ISOLATION_MODE", "tenant")
    monkeypatch.setenv("SENTINEL_TENANT_DB_DIR", str(Path(test_db_environment).parent / "tenants"))
    permissions = frozenset({"ingest:write", "events:read"})

    def test_user(request: Request):
        subject = request.headers.get("X-Test-Verified-Subject")
        return AuthenticatedUser(subject, permissions)

    app.dependency_overrides[get_current_user] = test_user

    def ingest(subject, event_id, user_id):
        client = TestClient(app)
        csv = (
            "event_id,timestamp,source,event_type,user_id,action\n"
            f"{event_id},2026-01-01T12:00:00Z,auth,login,{user_id},SUCCESS\n"
        )
        response = client.post(
            "/ingest",
            files={"file": ("events.csv", io.BytesIO(csv.encode()), "text/csv")},
            headers={"X-Test-Verified-Subject": subject},
        )
        return response.status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        statuses = list(executor.map(
            lambda args: ingest(*args),
            [
                ("auth0|concurrent-a", "evt-concurrent-a", "user-a"),
                ("auth0|concurrent-b", "evt-concurrent-b", "user-b"),
            ],
        ))
    assert statuses == [201, 201]

    # A fresh application client must recover both tenant databases from disk.
    with TestClient(app) as restarted_client:
        assert restarted_client.get("/events", headers={"X-Test-Verified-Subject": "auth0|concurrent-a"}).json()[0]["event_id"] == "evt-concurrent-a"
        assert restarted_client.get("/events", headers={"X-Test-Verified-Subject": "auth0|concurrent-b"}).json()[0]["event_id"] == "evt-concurrent-b"
    app.dependency_overrides.clear()
