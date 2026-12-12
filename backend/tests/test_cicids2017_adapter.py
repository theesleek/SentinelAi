import csv
from datetime import datetime, timezone

import pytest

from backend.ml.cicids2017 import (
    CICIDS2017Adapter,
    normalize_attack_label,
    parse_flow_timestamp,
)


HEADER = [
    "Flow ID",
    " Source IP",
    " Source Port",
    " Destination IP",
    " Destination Port",
    " Protocol",
    " Timestamp",
    " Flow Duration",
    " Total Fwd Packets",
    " Flow Bytes/s",
    " Label",
    " Attack Type",
    " Is Attack",
    " Binary Target",
]


def write_fixture(path, rows):
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(HEADER)
        writer.writerows(rows)
    return path


def flow_row(
    flow_id="flow-1",
    timestamp="7/7/2017 3:30",
    duration="120",
    bytes_per_second="12.5",
    label="BENIGN",
    attack_type="benign",
    is_attack="0",
    binary_target="0",
):
    return [
        flow_id,
        "192.168.10.5",
        "443",
        "192.168.10.10",
        "8443",
        "6",
        timestamp,
        duration,
        "4",
        bytes_per_second,
        label,
        attack_type,
        is_attack,
        binary_target,
    ]


def test_streams_cicflowmeter_schema_and_separates_targets(tmp_path):
    path = write_fixture(
        tmp_path / "cic_pilot.csv",
        [
            flow_row(),
            flow_row(
                flow_id="flow-2",
                timestamp="2017-07-07 03:35:00",
                duration="250",
                label="Web Attack - Brute Force",
                attack_type="web attack",
                is_attack="1",
            ),
        ],
    )
    adapter = CICIDS2017Adapter()

    chunks = list(adapter.iter_chunks(path, chunk_size=1))

    assert [len(chunk.records) for chunk in chunks] == [1, 1]
    record = chunks[0].records[0]
    assert record.raw_values[" Flow Duration"] == "120"
    assert record.predictors["flow_duration"] == 120.0
    assert record.predictors["source_port"] == 443.0
    assert record.predictors["destination_port"] == 8443.0
    assert "label" not in record.predictors
    assert "attack_type" not in record.predictors
    assert "is_attack" not in record.predictors
    assert "binary_target" not in record.predictors
    assert record.label_original == "BENIGN"
    assert record.label_normalized == "benign"
    assert record.timestamp == datetime(2017, 7, 7, 3, 30, tzinfo=timezone.utc)
    assert " Flow Duration" in chunks[0].original_columns
    assert "flow_duration" in chunks[0].normalized_columns
    assert chunks[0].target_column == " Label"
    assert set(chunks[0].excluded_columns) == {
        "flow_id",
        "source_ip",
        "destination_ip",
        "timestamp",
        "label",
        "attack_type",
        "is_attack",
        "binary_target",
    }
    assert adapter.last_audit is not None
    assert adapter.last_audit.feature_exclusion_reasons == {
        "flow_id": "identifier_or_context",
        "source_ip": "identifier_or_context",
        "destination_ip": "identifier_or_context",
        "timestamp": "identifier_or_context",
        "label": "ground_truth_target",
        "attack_type": "target_derived_leakage",
        "is_attack": "target_derived_leakage",
        "binary_target": "target_derived_leakage",
    }

    audit = adapter.last_audit
    assert audit is not None
    assert audit.total_records_processed == 2
    assert audit.accepted_records == 2
    assert audit.label_distribution == {
        "benign": 1,
        "web_attack_brute_force": 1,
    }
    assert audit.original_label_distribution == {
        "BENIGN": 1,
        "Web Attack - Brute Force": 1,
    }


def test_audit_counts_missing_invalid_numeric_duplicate_and_bad_timestamp(tmp_path):
    valid = flow_row(flow_id="good")
    missing_numeric = flow_row(
        flow_id="missing",
        duration="",
        bytes_per_second="not-a-number",
        label="DDoS",
    )
    invalid_timestamp = flow_row(flow_id="bad-time", timestamp="not a date")
    duplicate = valid.copy()
    duplicate_invalid_numeric = missing_numeric.copy()
    path = write_fixture(
        tmp_path / "audit.csv",
        [valid, missing_numeric, invalid_timestamp, duplicate, duplicate_invalid_numeric],
    )

    report = CICIDS2017Adapter().audit_csv(path, chunk_size=2)

    assert report.total_records_processed == 5
    assert report.accepted_records == 2
    assert report.duplicate_count == 2
    assert report.invalid_records == 1
    assert report.invalid_record_reasons == {"invalid_timestamp": 1}
    assert report.missing_values[" Flow Duration"] == 2
    assert report.invalid_numeric_values == {" Flow Bytes/s": 2}
    assert report.label_distribution == {"benign": 1, "ddos": 1}
    assert report.timestamp_coverage == {
        "start_utc": "2017-07-07T03:30:00+00:00",
        "end_utc": "2017-07-07T03:30:00+00:00",
    }
    assert report.memory_usage["peak_python_traced_bytes"] >= 0


def test_missing_label_is_invalid_and_not_a_predictor(tmp_path):
    path = write_fixture(
        tmp_path / "no_label.csv",
        [flow_row(label="", attack_type="unknown", is_attack="1")],
    )

    adapter = CICIDS2017Adapter()
    chunks = list(adapter.iter_chunks(path))

    assert chunks == []
    assert adapter.last_audit is not None
    assert adapter.last_audit.invalid_records == 1
    assert adapter.last_audit.invalid_record_reasons == {"missing_label": 1}


def test_invalid_timestamp_is_not_replaced_with_current_time():
    assert parse_flow_timestamp(None) is None
    assert parse_flow_timestamp("not a timestamp") is None
    assert parse_flow_timestamp("1") is None


@pytest.mark.parametrize(
    ("original", "normalized"),
    [
        ("BENIGN", "benign"),
        ("DDoS", "ddos"),
        ("DoS Hulk", "dos_hulk"),
        ("Web Attack - Brute Force", "web_attack_brute_force"),
    ],
)
def test_attack_label_normalization(original, normalized):
    assert normalize_attack_label(original) == normalized


def test_preserves_normalized_header_collisions_and_rejects_multiple_targets(tmp_path):
    collision_path = tmp_path / "collision.csv"
    collision_path.write_text(
        "Flow Duration,flow-duration,Timestamp,Label\n1,1,7/7/2017 3:30,BENIGN\n",
        encoding="utf-8",
    )
    collision_chunks = list(CICIDS2017Adapter().iter_chunks(collision_path))
    assert collision_chunks[0].records[0].predictors == {
        "flow_duration": 1.0,
        "flow_duration__duplicate_2": 1.0,
    }

    targets_path = tmp_path / "multiple_targets.csv"
    targets_path.write_text(
        "Timestamp,Label,Attack\n7/7/2017 3:30,BENIGN,BENIGN\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="exactly one target"):
        CICIDS2017Adapter().audit_csv(targets_path)


def test_rejects_malformed_row_without_silent_repair(tmp_path):
    path = tmp_path / "malformed.csv"
    path.write_text(
        "Timestamp,Flow Duration,Label\n7/7/2017 3:30,12,BENIGN,extra\n",
        encoding="utf-8",
    )

    report = CICIDS2017Adapter().audit_csv(path)

    assert report.invalid_records == 1
    assert report.invalid_record_reasons == {"malformed_row": 1}


def test_supports_cicids2017_ml_csv_without_timestamp_and_duplicate_header(tmp_path):
    path = tmp_path / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
    path.write_text(
        " Destination Port, Flow Duration, Fwd Header Length,Fwd Header Length, "
        "Is Attack,Is Attack, Label\n"
        "54865,3,40,40,0,0,BENIGN\n",
        encoding="utf-8",
    )

    adapter = CICIDS2017Adapter()
    chunks = list(adapter.iter_chunks(path, chunk_size=1))
    record = chunks[0].records[0]

    assert record.timestamp is None
    assert record.predictors["flow_duration"] == 3.0
    assert record.predictors["fwd_header_length"] == 40.0
    assert record.predictors["fwd_header_length__duplicate_2"] == 40.0
    assert "is_attack" not in record.predictors
    assert "is_attack__duplicate_2" not in record.predictors
    assert record.label_original == "BENIGN"
    assert adapter.last_audit is not None
    assert adapter.last_audit.timestamp_column_present is False
    assert adapter.last_audit.timestamp_coverage == {
        "start_utc": None,
        "end_utc": None,
    }
    assert adapter.last_audit.feature_exclusion_reasons[
        "is_attack__duplicate_2"
    ] == "target_derived_leakage"


def test_audit_report_never_overwrites_source_or_existing_report(tmp_path):
    from backend.ml.cicids2017 import write_audit_report

    path = write_fixture(tmp_path / "source.csv", [flow_row()])
    report = CICIDS2017Adapter().audit_csv(path)
    original = path.read_bytes()

    with pytest.raises(ValueError, match="must not overwrite"):
        write_audit_report(report, path, overwrite=True)
    assert path.read_bytes() == original

    report_path = tmp_path / "audit.json"
    write_audit_report(report, report_path)
    with pytest.raises(FileExistsError):
        write_audit_report(report, report_path)
