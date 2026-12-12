import io
from fastapi.testclient import TestClient
from backend.app.database import count_events


def test_ingest_auth_csv_success(client: TestClient):
    """Test successful ingestion and normalization of an authentication log CSV."""
    csv_data = (
        "timestamp,src_ip,username,hostname,event_type,action,severity,risk_score\n"
        "2026-09-20T10:15:30Z,192.168.1.105,rishi,CORP-WS-01,login,SUCCESS,INFO,10.0\n"
        "2026-09-20T10:18:42Z,198.51.100.45,anshika,VPN-GW-02,login,FAILED,MEDIUM,45.0\n"
        "2026-09-20T10:25:10Z,203.0.113.88,admin,DC-PRIMARY,privilege_escalation,FAILED,CRITICAL,95.0\n"
    )

    file_payload = {"file": ("auth_logs.csv", io.BytesIO(csv_data.encode("utf-8")), "text/csv")}
    response = client.post("/ingest?source=auth_service", files=file_payload)

    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "success"
    assert body["total_records"] == 3
    assert body["ingested_count"] == 3
    assert body["failed_count"] == 0
    assert len(body["event_ids"]) == 3
    assert body["duplicate_count"] == 0
    assert len(body["sample_events"]) == 3

    # Check normalization of first sample event
    sample = body["sample_events"][0]
    assert sample["source"] == "auth_service"
    assert sample["user_id"] == "rishi"
    assert sample["ip_address"] == "192.168.1.105"
    assert sample["device_id"] == "CORP-WS-01"
    assert sample["action"] == "SUCCESS"
    assert sample["severity"] == "INFO"
    assert sample["risk_score"] == 10.0

    # Verify persistence
    assert count_events() == 3


def test_ingest_upi_transactions_success(client: TestClient):
    """Test ingestion of financial/UPI transactions with synonym mappings and amount parsing."""
    csv_data = (
        "time,sender_upi,amount,device_id,location,status,anomaly_score,merchant_category\n"
        "2026-09-20T11:00:00Z,user1@okhdfcbank,\"$1,500.50\",DEV-MOB-9901,Delhi,SUCCESS,12.5,grocery\n"
        "2026-09-20T11:45:10Z,user1@okhdfcbank,\"₹50,000.00\",DEV-NEW-4412,Moscow,SUCCESS,92.0,wire_transfer\n"
    )

    file_payload = {"file": ("transactions.csv", io.BytesIO(csv_data.encode("utf-8")), "text/csv")}
    response = client.post("/ingest", files=file_payload)

    assert response.status_code == 201
    body = response.json()
    assert body["ingested_count"] == 2

    first_event = body["sample_events"][0]
    assert first_event["account_id"] == "user1@okhdfcbank"
    assert first_event["amount"] == 1500.50
    assert first_event["device_id"] == "DEV-MOB-9901"
    assert first_event["location"] == "Delhi"
    assert first_event["risk_score"] == 12.5
    # Ensure unmapped column is stored in metadata
    assert first_event["metadata"].get("merchant_category") == "grocery"

    second_event = body["sample_events"][1]
    assert second_event["amount"] == 50000.00
    assert second_event["location"] == "Moscow"
    assert second_event["risk_score"] == 92.0


def test_ingest_invalid_file_extension(client: TestClient):
    """Test rejecting files that do not have .csv extension."""
    payload = {"file": ("payload.json", io.BytesIO(b'{"key": "value"}'), "application/json")}
    response = client.post("/ingest", files=payload)

    assert response.status_code == 400
    assert "Only CSV files (.csv) are supported" in response.json()["detail"]


def test_ingest_empty_file(client: TestClient):
    """Test rejecting zero-byte files."""
    payload = {"file": ("empty.csv", io.BytesIO(b""), "text/csv")}
    response = client.post("/ingest", files=payload)

    assert response.status_code == 400
    assert "empty" in response.json()["detail"].lower()


def test_ingest_header_only_file(client: TestClient):
    """Test rejecting CSV with headers but no actual records."""
    csv_data = "timestamp,user_id,action\n"
    payload = {"file": ("header_only.csv", io.BytesIO(csv_data.encode("utf-8")), "text/csv")}
    response = client.post("/ingest", files=payload)

    assert response.status_code == 400
    assert "no data records" in response.json()["detail"].lower()


def test_ingest_rejects_upload_over_limit(client: TestClient, monkeypatch):
    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
    payload = {"file": ("large.csv", io.BytesIO(b"x" * (1024 * 1024 + 1)), "text/csv")}
    response = client.post("/ingest", files=payload)
    assert response.status_code == 413
    assert "1 MB" in response.json()["detail"]


def test_get_events_endpoint(client: TestClient):
    """Test retrieving stored events via GET /events."""
    csv_data = (
        "timestamp,user_id,event_type\n"
        "2026-09-20T12:00:00Z,user_alpha,login\n"
        "2026-09-20T12:05:00Z,user_beta,logout\n"
    )
    payload = {"file": ("events.csv", io.BytesIO(csv_data.encode("utf-8")), "text/csv")}
    client.post("/ingest", files=payload)

    get_resp = client.get("/events?limit=10")
    assert get_resp.status_code == 200
    events = get_resp.json()
    assert len(events) >= 2
    user_ids = [e["user_id"] for e in events]
    assert "user_alpha" in user_ids
    assert "user_beta" in user_ids


def test_ingest_duplicate_event_ids_are_reported_without_overwriting(client: TestClient):
    csv_data = (
        "event_id,timestamp,user_id,event_type,risk_score\n"
        "evt-duplicate-api,2026-01-01T00:00:00Z,original-user,login,10\n"
    )
    first = client.post(
        "/ingest",
        files={"file": ("first.csv", io.BytesIO(csv_data.encode()), "text/csv")},
    )
    second = client.post(
        "/ingest",
        files={
            "file": (
                "second.csv",
                io.BytesIO(csv_data.replace("original-user", "replacement-user").encode()),
                "text/csv",
            )
        },
    )

    assert first.status_code == 201
    assert second.status_code == 201
    assert second.json()["ingested_count"] == 0
    assert second.json()["duplicate_count"] == 1
    events = client.get("/events?limit=10").json()
    stored = next(event for event in events if event["event_id"] == "evt-duplicate-api")
    assert stored["user_id"] == "original-user"


def test_ingest_reports_invalid_explicit_values_as_row_errors(client: TestClient):
    csv_data = (
        "event_id,timestamp,user_id,amount,risk_score\n"
        "evt-invalid,not-a-timestamp,user-invalid,not-a-number,not-a-score\n"
    )
    response = client.post(
        "/ingest",
        files={"file": ("invalid.csv", io.BytesIO(csv_data.encode()), "text/csv")},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "failed"
    assert body["ingested_count"] == 0
    assert body["failed_count"] == 1
    assert "Invalid timestamp" in body["errors"][0]
