"""Streaming adapter and audit utility for CIC-IDS2017 flow CSV files."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import sqlite3
import time
import tracemalloc
from collections import Counter
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from dateutil import parser as date_parser


SCHEMA_VERSION = "cicids2017-cicflowmeter-v1"

_NUMERIC_CIC_COLUMNS = {
    "source_port", "destination_port", "protocol", "flow_duration",
    "total_fwd_packets", "total_backward_packets",
    "total_bwd_packets",
    "total_length_of_fwd_packets", "total_length_of_bwd_packets",
    "fwd_packet_length_max", "fwd_packet_length_min", "fwd_packet_length_mean",
    "fwd_packet_length_std", "bwd_packet_length_max", "bwd_packet_length_min",
    "bwd_packet_length_mean", "bwd_packet_length_std", "flow_bytes_s",
    "flow_packets_s", "flow_iat_mean", "flow_iat_std", "flow_iat_max",
    "flow_iat_min", "fwd_iat_total", "fwd_iat_mean", "fwd_iat_std",
    "fwd_iat_max", "fwd_iat_min", "bwd_iat_total", "bwd_iat_mean",
    "bwd_iat_std", "bwd_iat_max", "bwd_iat_min", "fwd_psh_flags",
    "bwd_psh_flags", "fwd_urg_flags", "bwd_urg_flags", "fwd_header_length",
    "bwd_header_length",     "fwd_packets_s", "bwd_packets_s", "fwd_pkts_s", "bwd_pkts_s",
    "flow_byts_s", "flow_pkts_s", "min_packet_length",
    "max_packet_length", "packet_length_mean", "packet_length_std",
    "packet_length_variance", "fin_flag_count", "syn_flag_count",
    "rst_flag_count", "psh_flag_count", "ack_flag_count", "urg_flag_count",
    "cwe_flag_count", "ece_flag_count", "down_up_ratio", "average_packet_size",
    "avg_fwd_segment_size", "avg_bwd_segment_size", "fwd_header_length_1",
    "fwd_avg_bytes_bulk", "fwd_avg_packets_bulk", "fwd_avg_bulk_rate",
    "bwd_avg_bytes_bulk", "bwd_avg_packets_bulk", "bwd_avg_bulk_rate",
    "subflow_fwd_packets", "subflow_fwd_bytes", "subflow_bwd_packets",
    "subflow_bwd_bytes", "init_win_bytes_forward", "init_win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward", "active_mean", "active_std",
    "active_max", "active_min", "idle_mean", "idle_std", "idle_max", "idle_min",
}

_TARGET_NAMES = {
    "label", "attack", "attack_label", "class", "class_label", "target",
    "target_label",
}
_LABEL_DERIVED_NAMES = {
    "binary_label", "multiclass_label", "binary_target", "multiclass_target",
    "ground_truth", "groundtruth", "is_attack", "is_benign", "is_malicious",
    "is_threat", "is_anomaly", "attack_flag", "benign_flag", "malicious_flag",
    "threat_flag",
}
_CONTEXT_NAMES = {
    "flow_id", "source_ip", "destination_ip", "timestamp",
}


def normalize_column_name(value: str) -> str:
    """Normalize CICFlowMeter header spelling without losing its original name."""
    value = value.strip().lstrip("\ufeff").casefold()
    value = re.sub(r"[^a-z0-9]+", "_", value)
    return value.strip("_")


def normalize_attack_label(value: str) -> str:
    """Return a stable lowercase slug; preserve the source label separately."""
    normalized = re.sub(r"[^a-z0-9]+", "_", value.strip().casefold()).strip("_")
    return normalized or "unknown"


def parse_flow_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse a dataset timestamp to UTC; never replace invalid input with now."""
    if value is None or not value.strip():
        return None
    timestamp_text = value.strip()
    if not re.search(r"\b(?:19|20)\d{2}\b", timestamp_text):
        return None
    if not re.search(r"\b\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?\b", timestamp_text):
        return None
    try:
        parsed = date_parser.parse(
            timestamp_text,
            default=datetime(2000, 1, 1),
        )
    except (ValueError, OverflowError, TypeError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class CICFlowRecord:
    """One validated flow with raw source values and separated model inputs/target."""

    raw_values: dict[str, Optional[str]]
    predictors: dict[str, Any]
    timestamp: Optional[datetime]
    label_original: str
    label_normalized: str


@dataclass(frozen=True)
class CICFlowChunk:
    """A bounded batch yielded by the streaming reader."""

    records: list[CICFlowRecord]
    original_columns: tuple[str, ...]
    normalized_columns: tuple[str, ...]
    predictor_columns: tuple[str, ...]
    target_column: str
    excluded_columns: tuple[str, ...]


@dataclass
class CICIDS2017Audit:
    schema_version: str
    source_file: str
    source_size_bytes: int
    total_records_processed: int = 0
    accepted_records: int = 0
    original_columns: list[str] = field(default_factory=list)
    normalized_columns: list[str] = field(default_factory=list)
    timestamp_column_present: bool = False
    predictor_columns: list[str] = field(default_factory=list)
    target_column: Optional[str] = None
    excluded_columns: list[str] = field(default_factory=list)
    feature_exclusion_reasons: dict[str, str] = field(default_factory=dict)
    label_distribution: dict[str, int] = field(default_factory=dict)
    original_label_distribution: dict[str, int] = field(default_factory=dict)
    missing_values: dict[str, int] = field(default_factory=dict)
    invalid_numeric_values: dict[str, int] = field(default_factory=dict)
    duplicate_count: int = 0
    invalid_records: int = 0
    invalid_record_reasons: dict[str, int] = field(default_factory=dict)
    timestamp_coverage: dict[str, Optional[str]] = field(
        default_factory=lambda: {"start_utc": None, "end_utc": None}
    )
    memory_usage: dict[str, int] = field(default_factory=dict)
    processing_seconds: float = 0.0
    records_per_second: float = 0.0
    duplicate_index_peak_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CICIDS2017Adapter:
    """Read CIC-IDS2017 flow CSVs in bounded chunks without fitting a model."""

    def __init__(self) -> None:
        self.last_audit: Optional[CICIDS2017Audit] = None

    def iter_chunks(
        self,
        path: str | Path,
        chunk_size: int = 10_000,
    ) -> Iterator[CICFlowChunk]:
        if chunk_size < 1:
            raise ValueError("chunk_size must be at least 1")

        source = Path(path)
        if not source.is_file():
            raise FileNotFoundError(f"CIC-IDS2017 CSV not found: {source}")

        tracing_started_here = not tracemalloc.is_tracing()
        if tracing_started_here:
            tracemalloc.start()
        start_time = time.perf_counter()
        initial_current, _ = tracemalloc.get_traced_memory()
        audit = CICIDS2017Audit(
            schema_version=SCHEMA_VERSION,
            source_file=str(source),
            source_size_bytes=source.stat().st_size,
        )
        label_counts: Counter[str] = Counter()
        original_label_counts: Counter[str] = Counter()
        missing_counts: Counter[str] = Counter()
        invalid_numeric_counts: Counter[str] = Counter()
        invalid_reasons: Counter[str] = Counter()
        timestamp_min: Optional[datetime] = None
        timestamp_max: Optional[datetime] = None
        batch: list[CICFlowRecord] = []

        # An ephemeral SQLite database keeps duplicate detection disk-backed
        # rather than retaining one Python object per row in memory.
        with closing(sqlite3.connect("")) as duplicate_db:
            duplicate_db.execute(
                "CREATE TABLE seen_rows (digest BLOB PRIMARY KEY) WITHOUT ROWID"
            )
            try:
                with source.open("r", encoding="utf-8-sig", newline="") as csv_file:
                    reader = csv.reader(csv_file)
                    original_columns = next(reader, None)
                    if not original_columns:
                        raise ValueError("CSV header is missing or empty")

                    original_columns = list(original_columns)
                    if any(not name for name in original_columns):
                        raise ValueError("CSV contains an empty column name")
                    normalized_base_columns = [
                        normalize_column_name(name) for name in original_columns
                    ]
                    if any(not name for name in normalized_base_columns):
                        raise ValueError("CSV contains a column name that normalizes to empty")
                    timestamp_indexes = [
                        index for index, name in enumerate(normalized_base_columns)
                        if name == "timestamp"
                    ]
                    if len(timestamp_indexes) > 1:
                        raise ValueError("CSV contains multiple Timestamp columns.")

                    target_indexes = [
                        index for index, name in enumerate(normalized_base_columns)
                        if name in _TARGET_NAMES
                    ]
                    if len(target_indexes) != 1:
                        raise ValueError(
                            "Expected exactly one target column named Label, Attack, "
                            "Class, or Target."
                        )

                    target_index = target_indexes[0]
                    raw_column_names = self._unique_names(original_columns, " [")
                    normalized_columns = self._unique_names(
                        normalized_base_columns, "__duplicate_"
                    )
                    target_column = raw_column_names[target_index]
                    excluded_indexes = {
                        index for index, name in enumerate(normalized_columns)
                        if (
                            index == target_index
                            or self._base_column_name(name) in _CONTEXT_NAMES
                            or self._is_label_derived(name)
                        )
                    }
                    excluded_columns = [
                        normalized_columns[index]
                        for index in sorted(excluded_indexes)
                    ]
                    predictor_indexes = [
                        index for index in range(len(original_columns))
                        if index not in excluded_indexes
                    ]
                    predictor_columns = [
                        normalized_columns[index] for index in predictor_indexes
                    ]

                    audit.original_columns = original_columns
                    audit.normalized_columns = normalized_columns
                    audit.predictor_columns = predictor_columns
                    audit.target_column = target_column
                    audit.excluded_columns = excluded_columns
                    audit.feature_exclusion_reasons = {
                        normalized_columns[index]: self._exclusion_reason(
                            normalized_columns[index], index == target_index
                        )
                        for index in sorted(excluded_indexes)
                    }
                    missing_counts.update({column: 0 for column in raw_column_names})

                    for row in reader:
                        audit.total_records_processed += 1
                        raw_values: dict[str, Optional[str]] = {
                            raw_column_names[index]: row[index] if index < len(row) else None
                            for index in range(len(raw_column_names))
                        }
                        for original, value in raw_values.items():
                            if value is None or not value.strip():
                                missing_counts[original] += 1

                        structurally_invalid = len(row) != len(original_columns)
                        if structurally_invalid:
                            audit.invalid_records += 1
                            invalid_reasons["malformed_row"] += 1
                            continue

                        predictors: dict[str, Any] = {}
                        for index in predictor_indexes:
                            original = original_columns[index]
                            normalized = normalized_columns[index]
                            base_name = normalized_base_columns[index]
                            value = raw_values[raw_column_names[index]]
                            if value is None or not value.strip():
                                predictors[normalized] = None
                            elif base_name in _NUMERIC_CIC_COLUMNS:
                                try:
                                    numeric_value = float(value.strip())
                                    if not math.isfinite(numeric_value):
                                        raise ValueError("non-finite numeric value")
                                    predictors[normalized] = numeric_value
                                except ValueError:
                                    predictors[normalized] = None
                                    invalid_numeric_counts[original] += 1
                            else:
                                predictors[normalized] = value.strip()

                        digest = hashlib.sha256(
                            json.dumps(
                                raw_values,
                                sort_keys=True,
                                ensure_ascii=False,
                                separators=(",", ":"),
                            ).encode("utf-8")
                        ).digest()
                        try:
                            duplicate_db.execute(
                                "INSERT INTO seen_rows(digest) VALUES (?)", (digest,)
                            )
                        except sqlite3.IntegrityError:
                            audit.duplicate_count += 1
                            continue

                        label_original = raw_values[target_column]
                        parsed_timestamp = None
                        row_reasons: list[str] = []
                        if label_original is None or not label_original.strip():
                            row_reasons.append("missing_label")
                        if timestamp_indexes:
                            timestamp_original = raw_values[
                                raw_column_names[timestamp_indexes[0]]
                            ]
                            parsed_timestamp = parse_flow_timestamp(timestamp_original)
                            if parsed_timestamp is None:
                                row_reasons.append("invalid_timestamp")
                        if row_reasons:
                            audit.invalid_records += 1
                            invalid_reasons.update(row_reasons)
                            continue

                        assert label_original is not None
                        normalized_label = normalize_attack_label(label_original)
                        label_counts[normalized_label] += 1
                        original_label_counts[label_original] += 1
                        if parsed_timestamp is not None:
                            timestamp_min = (
                                parsed_timestamp if timestamp_min is None
                                else min(timestamp_min, parsed_timestamp)
                            )
                            timestamp_max = (
                                parsed_timestamp if timestamp_max is None
                                else max(timestamp_max, parsed_timestamp)
                            )
                        batch.append(
                            CICFlowRecord(
                                raw_values=raw_values,
                                predictors=predictors,
                                timestamp=parsed_timestamp,
                                label_original=label_original,
                                label_normalized=normalized_label,
                            )
                        )
                        audit.accepted_records += 1

                        if len(batch) >= chunk_size:
                            duplicate_db.commit()
                            audit.duplicate_index_peak_bytes = max(
                                audit.duplicate_index_peak_bytes,
                                self._sqlite_size_bytes(duplicate_db),
                            )
                            yield CICFlowChunk(
                                records=batch,
                                original_columns=tuple(original_columns),
                                normalized_columns=tuple(normalized_columns),
                                predictor_columns=tuple(predictor_columns),
                                target_column=target_column,
                                excluded_columns=tuple(excluded_columns),
                            )
                            batch = []

                    duplicate_db.commit()
                    audit.duplicate_index_peak_bytes = max(
                        audit.duplicate_index_peak_bytes,
                        self._sqlite_size_bytes(duplicate_db),
                    )
                    if batch:
                        yield CICFlowChunk(
                            records=batch,
                            original_columns=tuple(original_columns),
                            normalized_columns=tuple(normalized_columns),
                            predictor_columns=tuple(predictor_columns),
                            target_column=target_column,
                            excluded_columns=tuple(excluded_columns),
                        )
            finally:
                _, peak = tracemalloc.get_traced_memory()
                audit.processing_seconds = round(time.perf_counter() - start_time, 6)
                audit.records_per_second = round(
                    audit.total_records_processed / audit.processing_seconds, 2
                ) if audit.processing_seconds else 0.0
                audit.memory_usage = {
                    "peak_python_traced_bytes": max(0, peak - initial_current)
                }
                audit.label_distribution = dict(sorted(label_counts.items()))
                audit.original_label_distribution = dict(sorted(original_label_counts.items()))
                audit.missing_values = dict(sorted(missing_counts.items()))
                audit.invalid_numeric_values = dict(sorted(invalid_numeric_counts.items()))
                audit.invalid_record_reasons = dict(sorted(invalid_reasons.items()))
                audit.timestamp_column_present = bool(timestamp_indexes) if "timestamp_indexes" in locals() else False
                if timestamp_min is not None and timestamp_max is not None:
                    audit.timestamp_coverage = {
                        "start_utc": timestamp_min.isoformat(),
                        "end_utc": timestamp_max.isoformat(),
                    }
                self.last_audit = audit
                if tracing_started_here:
                    tracemalloc.stop()

    def audit_csv(
        self,
        path: str | Path,
        chunk_size: int = 10_000,
    ) -> CICIDS2017Audit:
        """Stream a CSV to completion and return its audit without retaining rows."""
        for _chunk in self.iter_chunks(path, chunk_size=chunk_size):
            pass
        if self.last_audit is None:
            raise RuntimeError("CIC-IDS2017 audit did not complete")
        return self.last_audit

    @staticmethod
    def _is_label_derived(name: str) -> bool:
        base_name = CICIDS2017Adapter._base_column_name(name)
        if base_name in _TARGET_NAMES or base_name in _LABEL_DERIVED_NAMES:
            return True
        return (
            base_name.startswith(
                ("label_", "attack_", "target_", "class_", "category_", "ground_truth_")
            )
            or base_name.endswith(("_label", "_target", "_class"))
            or "label" in base_name.split("_")
        )

    @staticmethod
    def _base_column_name(name: str) -> str:
        return re.sub(r"__duplicate_\d+$", "", name)

    @staticmethod
    def _exclusion_reason(name: str, is_target: bool) -> str:
        if is_target:
            return "ground_truth_target"
        if CICIDS2017Adapter._base_column_name(name) in _CONTEXT_NAMES:
            return "identifier_or_context"
        return "target_derived_leakage"

    @staticmethod
    def _unique_names(names: list[str], duplicate_suffix: str) -> list[str]:
        seen: Counter[str] = Counter()
        unique: list[str] = []
        for name in names:
            seen[name] += 1
            if seen[name] == 1:
                unique.append(name)
            elif duplicate_suffix == " [":
                unique.append(f"{name}{duplicate_suffix}{seen[name]}]")
            else:
                unique.append(f"{name}{duplicate_suffix}{seen[name]}")
        return unique

    @staticmethod
    def _sqlite_size_bytes(connection: sqlite3.Connection) -> int:
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        return page_count * page_size


def write_audit_report(
    report: CICIDS2017Audit,
    output_path: str | Path,
    overwrite: bool = False,
) -> None:
    """Write JSON audit output without replacing an existing report by default."""
    path = Path(output_path)
    if path.resolve() == Path(report.source_file).resolve():
        raise ValueError("Audit report path must not overwrite the source CSV.")
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if overwrite else "x"
    with path.open(mode, encoding="utf-8") as output_file:
        json.dump(report.to_dict(), output_file, indent=2, ensure_ascii=False)
        output_file.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Audit CIC-IDS2017 flow CSV data without training a model."
    )
    parser.add_argument("csv_path", help="Path to one CIC-IDS2017 flow CSV file")
    parser.add_argument("--chunk-size", type=int, default=10_000)
    parser.add_argument("--output", help="Optional JSON audit report path")
    parser.add_argument(
        "--overwrite-report",
        action="store_true",
        help="Allow replacing the specified audit report; never changes the input CSV.",
    )
    args = parser.parse_args()

    adapter = CICIDS2017Adapter()
    report = adapter.audit_csv(args.csv_path, chunk_size=args.chunk_size)
    serialized = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if args.output:
        write_audit_report(report, args.output, overwrite=args.overwrite_report)
    print(serialized)


if __name__ == "__main__":
    main()
