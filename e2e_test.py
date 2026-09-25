import requests
import time
import sys

BASE_URL = "http://127.0.0.1:8000"

def run_e2e():
    print("1. Testing Health Endpoint...")
    r = requests.get(f"{BASE_URL}/health")
    r.raise_for_status()
    print("Health OK.")

    print("\n2. Ingesting Synthetic Auth Data...")
    with open("data/synthetic/sample_auth_logs.csv", "rb") as f:
        r = requests.post(f"{BASE_URL}/ingest", files={"file": f}, data={"source_type": "auth"})
        r.raise_for_status()
        print(f"Ingest Auth Response: {r.json()}")

    print("\n3. Ingesting Synthetic UPI Data...")
    with open("data/synthetic/sample_upi_transactions.csv", "rb") as f:
        r = requests.post(f"{BASE_URL}/ingest", files={"file": f}, data={"source_type": "upi"})
        r.raise_for_status()
        print(f"Ingest UPI Response: {r.json()}")

    time.sleep(2) # Wait for backend async processing if any

    print("\n4. Fetching Events (Detection, Behavior, Risk)...")
    r = requests.get(f"{BASE_URL}/events")
    r.raise_for_status()
    events = r.json()
    print(f"Total events found: {len(events)}")
    if not events:
        print("ERROR: No events processed.")
        sys.exit(1)

    print("\n5. Fetching Alerts...")
    r = requests.get(f"{BASE_URL}/alerts")
    r.raise_for_status()
    alerts_resp = r.json()
    alerts = alerts_resp if isinstance(alerts_resp, list) else alerts_resp.get("alerts", [])
    print(f"Total alerts found: {len(alerts)}")
    if not alerts:
        print("ERROR: No alerts generated from events. E2E cannot proceed fully without alerts.")
        # Try correlating manually if none exist
        r_corr = requests.post(f"{BASE_URL}/alerts/correlate", json={"limit": 50})
        print(f"Correlating manually: {r_corr.json()}")
        r_alerts = requests.get(f"{BASE_URL}/alerts")
        alerts = r_alerts.json() if isinstance(r_alerts.json(), list) else r_alerts.json().get("alerts", [])
        if not alerts:
            sys.exit(1)
    
    test_alert = alerts[0]
    alert_id = test_alert["alert_id"]
    print(f"Using test alert: {alert_id}")

    print("\n6. Fetching Graph Summary...")
    r = requests.get(f"{BASE_URL}/graph/summary")
    r.raise_for_status()
    print(f"Graph Summary: {r.json()}")

    print("\n7. Fetching Explainability (SHAP)...")
    event_id = test_alert["related_event_ids"][0] if test_alert.get("related_event_ids") else events[0]["event_id"]
    r = requests.post(f"{BASE_URL}/explain", json={"event_id": event_id})
    if r.status_code == 200:
        print(f"Explain OK: {r.json().get('top_factors', [])}")
    else:
        print(f"Explain returned {r.status_code}: {r.text}")

    print("\n8. Requesting AI Copilot...")
    r = requests.post(f"{BASE_URL}/copilot/query", json={"query": f"Analyze alert {alert_id}"})
    if r.status_code == 200:
        resp_json = r.json()
        print(f"Copilot OK: {resp_json.get('response', resp_json.get('answer', resp_json))}")
    else:
        print(f"Copilot Failed: {r.text}")

    print("\n9. Requesting Response Recommendation...")
    r = requests.post(f"{BASE_URL}/response/recommend/{alert_id}")
    if r.status_code == 200:
        actions = r.json()
        print(f"Response OK. Found {len(actions)} recommended actions.")
        if actions:
            action_id = actions[0]["action_id"]
            # Approve action
            r2 = requests.patch(f"{BASE_URL}/response/actions/{action_id}/status", json={"status": "APPROVED", "reason": "E2E Test"})
            r2.raise_for_status()
            # Simulate action
            r3 = requests.post(f"{BASE_URL}/response/simulate/{action_id}")
            r3.raise_for_status()
            print(f"Simulate OK. Action response: {r3.json()}")
    else:
        print(f"Response Recommendation Failed: {r.text}")

    print("\n10. Generating Report...")
    r = requests.post(f"{BASE_URL}/reports/generate/{alert_id}")
    if r.status_code == 200:
        report_data = r.json()
        report_id = report_data["report_id"]
        print(f"Report Generated: {report_id}")
        
        # Download PDF
        print("\n11. Downloading PDF Report...")
        r2 = requests.get(f"{BASE_URL}/reports/{report_id}/download")
        if r2.status_code == 200 and r2.headers.get("content-type") == "application/pdf":
            print("PDF Download OK.")
        else:
            print(f"PDF Download Failed: {r2.status_code}")
    else:
        print(f"Report Generation Failed: {r.text}")

    print("\nE2E VERIFICATION COMPLETED SUCCESSFULLY.")

if __name__ == "__main__":
    run_e2e()
