import importlib.util
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB


MIGRATION_PATH = (
    Path(__file__).parents[2] / "alembic" / "versions" / "0002_application_schema.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("application_schema", MIGRATION_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class RecordingOperations:
    def __init__(self):
        self.tables = {}
        self.indexes = []
        self.drops = []

    def create_table(self, name, *elements, **_kwargs):
        self.tables[name] = elements

    def create_index(self, name, table, columns, **_kwargs):
        self.indexes.append((name, table, tuple(columns)))

    def drop_index(self, name, **_kwargs):
        self.drops.append(("index", name))

    def drop_table(self, name, **_kwargs):
        self.drops.append(("table", name))


def _columns(elements):
    return {element.name: element for element in elements if isinstance(element, sa.Column)}


def _constraints(elements):
    return [element for element in elements if isinstance(element, sa.Constraint)]


def test_upgrade_declares_all_tenant_owned_tables(monkeypatch):
    migration = _load_migration()
    operations = RecordingOperations()
    monkeypatch.setattr(migration, "op", operations)

    migration.upgrade()

    expected = {
        "tenant_metadata",
        "events",
        "alerts",
        "incidents",
        "incident_alerts",
        "incident_events",
        "incident_evidence",
        "incident_timeline",
        "incident_audit",
        "response_actions",
        "response_audit_logs",
        "incident_reports",
    }
    assert set(operations.tables) == expected
    for table_name, elements in operations.tables.items():
        columns = _columns(elements)
        assert "tenant_id" in columns, table_name
        assert columns["tenant_id"].nullable is False

    assert any(
        isinstance(element, sa.ForeignKeyConstraint)
        and element.name == "fk_incident_events_event"
        for element in _constraints(operations.tables["incident_events"])
    )
    assert any(
        isinstance(element, sa.ForeignKeyConstraint)
        and element.name == "fk_response_audit_action"
        for element in _constraints(operations.tables["response_audit_logs"])
    )


def test_json_columns_use_postgresql_jsonb():
    migration = _load_migration()
    operations = RecordingOperations()
    migration.op = operations

    migration.upgrade()

    event_columns = _columns(operations.tables["events"])
    alert_columns = _columns(operations.tables["alerts"])
    report_columns = _columns(operations.tables["incident_reports"])
    assert isinstance(event_columns["metadata"].type, JSONB)
    assert isinstance(alert_columns["related_event_ids"].type, JSONB)
    assert isinstance(report_columns["full_json"].type, JSONB)


def test_upgrade_has_no_destructive_operations_and_downgrade_is_ordered(monkeypatch):
    migration = _load_migration()
    operations = RecordingOperations()
    monkeypatch.setattr(migration, "op", operations)

    migration.upgrade()
    assert operations.drops == []

    migration.downgrade()
    dropped_tables = [name for kind, name in operations.drops if kind == "table"]
    assert dropped_tables[0] == "incident_reports"
    assert dropped_tables[-1] == "tenant_metadata"
