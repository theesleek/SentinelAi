import csv
import io
import math
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from dateutil import parser as date_parser
from backend.app.models import CanonicalEvent, EventStatus, SeverityLevel

# Synonyms for field normalization
FIELD_SYNONYMS: Dict[str, List[str]] = {
    "event_id": ["event_id", "id", "uuid", "transaction_id", "txn_id", "log_id", "alert_id", "incident_id"],
    "timestamp": ["timestamp", "time", "datetime", "date", "event_time", "trans_date_trans_time", "created_at", "logged_at"],
    "source": ["source", "log_source", "origin", "data_source", "channel", "service", "provider"],
    "event_type": ["event_type", "type", "category", "action_type", "log_type", "activity", "event"],
    "user_id": ["user_id", "user", "username", "src_user", "customer_id", "cust_id", "client_id", "employee_id"],
    "account_id": ["account_id", "account", "account_no", "acc_no", "upi_id", "sender_upi", "wallet_id", "card_number", "cc_num"],
    "device_id": ["device_id", "device", "endpoint", "host", "hostname", "machine_id", "mac_address", "asset_id"],
    "ip_address": ["ip_address", "ip", "src_ip", "source_ip", "client_ip", "remote_ip", "host_ip"],
    "location": ["location", "city", "country", "geo", "region", "state", "ip_location"],
    "amount": ["amount", "txn_amount", "amt", "value", "price", "transfer_amount"],
    "action": ["action", "outcome", "result", "status_code", "operation", "disposition"],
    "risk_score": ["risk_score", "score", "risk", "fraud_score", "threat_score", "anomaly_score"],
    "severity": ["severity", "level", "priority", "threat_level"],
    "status": ["status", "state", "event_status"]
}


def clean_header(header: str) -> str:
    """Normalizes header string: removes BOM, lowercases, replaces spaces/dashes with underscores."""
    if not header:
        return ""
    h = header.strip().lstrip("\ufeff").lower()
    h = re.sub(r"[\s\-]+", "_", h)
    h = re.sub(r"[^\w_]", "", h)
    return h


def parse_timestamp(value: Any) -> datetime:
    """Parses various timestamp representations into a timezone-aware UTC datetime."""
    if value is None or value == "":
        return datetime.now(timezone.utc)

    if isinstance(value, (int, float)):
        # Check for Unix epoch in milliseconds vs seconds
        if value > 1e11:
            return datetime.fromtimestamp(value / 1000.0, tz=timezone.utc)
        return datetime.fromtimestamp(value, tz=timezone.utc)

    val_str = str(value).strip()
    if not val_str:
        return datetime.now(timezone.utc)

    # Check if numeric string
    try:
        num = float(val_str)
        if num > 1e11:
            return datetime.fromtimestamp(num / 1000.0, tz=timezone.utc)
        return datetime.fromtimestamp(num, tz=timezone.utc)
    except ValueError:
        pass

    # Use flexible date_parser. An explicitly supplied invalid timestamp is a
    # row error; silently replacing it with "now" destroys event chronology.
    try:
        dt = date_parser.parse(val_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt
    except Exception:
        raise ValueError(f"Invalid timestamp: {value!r}")


def parse_amount(value: Any) -> Optional[float]:
    """Cleans currency strings, symbols, and commas into a float."""
    if value is None or value == "":
        return None
    try:
        val_str = str(value).replace("$", "").replace("₹", "").replace("€", "").replace(",", "").strip()
        result = float(val_str)
        if not math.isfinite(result):
            raise ValueError
        return result
    except (ValueError, TypeError):
        raise ValueError(f"Invalid amount: {value!r}")


def map_columns_to_canonical(headers: List[str]) -> Dict[str, str]:
    """
    Creates a mapping from raw CSV header names to canonical field names.
    Returns: {raw_header: canonical_field_name}
    """
    mapping: Dict[str, str] = {}
    cleaned_to_raw = {clean_header(h): h for h in headers if h}

    assigned_canonical = set()
    for canonical_field, synonyms in FIELD_SYNONYMS.items():
        for syn in synonyms:
            if syn in cleaned_to_raw and canonical_field not in assigned_canonical:
                mapping[cleaned_to_raw[syn]] = canonical_field
                assigned_canonical.add(canonical_field)
                break

    return mapping


def normalize_record(
    raw_record: Dict[str, Any],
    column_mapping: Dict[str, str],
    default_source: str = "csv_upload"
) -> CanonicalEvent:
    """Normalizes a raw dictionary row into a validated CanonicalEvent."""
    canonical_data: Dict[str, Any] = {}
    metadata: Dict[str, Any] = {}

    for raw_key, raw_val in raw_record.items():
        if raw_val is None:
            continue
        cleaned_val = raw_val.strip() if isinstance(raw_val, str) else raw_val
        if cleaned_val == "":
            continue

        canonical_field = column_mapping.get(raw_key)
        if canonical_field:
            canonical_data[canonical_field] = cleaned_val
        else:
            metadata[raw_key] = cleaned_val

    # Ensure event_id
    event_id = str(canonical_data.get("event_id") or uuid.uuid4())

    # Ensure timestamp
    timestamp = parse_timestamp(canonical_data.get("timestamp"))

    # Ensure source
    source = str(canonical_data.get("source") or default_source).strip()

    # Ensure event_type
    event_type = str(canonical_data.get("event_type") or "generic_event").strip()

    # Parse amount
    amount = parse_amount(canonical_data.get("amount"))

    # Parse risk_score
    risk_score = canonical_data.get("risk_score", 0.0)
    if risk_score not in (None, ""):
        try:
            risk_score = float(risk_score)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid risk_score: {risk_score!r}") from exc
        if not math.isfinite(risk_score) or not 0.0 <= risk_score <= 100.0:
            raise ValueError(f"risk_score must be between 0 and 100: {risk_score!r}")

    # Parse severity
    severity_val = canonical_data.get("severity", "INFO")

    # Parse status
    status_val = canonical_data.get("status", "NEW")

    return CanonicalEvent(
        event_id=event_id,
        timestamp=timestamp,
        source=source,
        event_type=event_type,
        user_id=canonical_data.get("user_id"),
        account_id=canonical_data.get("account_id"),
        device_id=canonical_data.get("device_id"),
        ip_address=canonical_data.get("ip_address"),
        location=canonical_data.get("location"),
        amount=amount,
        action=canonical_data.get("action"),
        risk_score=risk_score,
        severity=severity_val,
        status=status_val,
        metadata=metadata
    )


def process_csv_content(
    content_str: str,
    default_source: str = "csv_upload"
) -> Tuple[List[CanonicalEvent], List[str]]:
    """
    Parses CSV content text, maps headers, normalizes rows into CanonicalEvents,
    and collects any parsing or validation errors.
    """
    if not content_str or not content_str.strip():
        raise ValueError("CSV content is empty")

    reader = csv.DictReader(io.StringIO(content_str))
    if not reader.fieldnames:
        raise ValueError("CSV header is missing or empty")

    headers = [h for h in reader.fieldnames if h]
    if not headers:
        raise ValueError("CSV contains no valid headers")

    column_mapping = map_columns_to_canonical(headers)

    events: List[CanonicalEvent] = []
    errors: List[str] = []

    for row_idx, row in enumerate(reader, start=1):
        # Skip completely empty rows
        if not any(v.strip() for v in row.values() if isinstance(v, str)):
            continue
        try:
            if None in row:
                raise ValueError("row contains more fields than the CSV header")
            event = normalize_record(row, column_mapping, default_source=default_source)
            events.append(event)
        except Exception as e:
            errors.append(f"Row {row_idx}: {str(e)}")

    if not events and not errors:
        raise ValueError("CSV contains header but no data records")

    return events, errors
