"""Convert Phase 2B tenant keys to internal UUIDs.

Every existing tenant must have ``tenant_metadata.tenant_uuid`` populated by
an approved ownership-mapping process before this revision runs. The revision
never infers ownership and aborts before dropping legacy constraints when any
mapping or relationship is invalid.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "0004_tenant_uuid_conversion"
down_revision: Union[str, None] = "0003_registry_preparation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CHILD_TABLES = (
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
)

OLD_INDEXES = {
    "events": (
        "ix_events_tenant_timestamp",
        "ix_events_tenant_source",
        "ix_events_tenant_event_type",
        "ix_events_tenant_user",
        "ix_events_tenant_ip",
    ),
    "alerts": (
        "ix_alerts_tenant_status",
        "ix_alerts_tenant_severity",
        "ix_alerts_tenant_entity",
    ),
    "incidents": (
        "ix_incidents_tenant_status",
        "ix_incidents_tenant_severity",
        "ix_incidents_tenant_owner",
    ),
    "incident_alerts": ("ix_incident_alerts_tenant_alert",),
    "incident_events": ("ix_incident_events_tenant_event",),
    "incident_evidence": ("ix_incident_evidence_tenant_incident",),
    "incident_timeline": ("ix_incident_timeline_tenant_incident",),
    "incident_audit": ("ix_incident_audit_tenant_incident",),
    "incident_reports": ("ix_incident_reports_tenant_incident",),
}

OLD_PRIMARY_KEYS = {
    "events": "pk_event_id",
    "alerts": "pk_alert_id",
    "incidents": "pk_incident_id",
    "incident_alerts": "pk_incident_alerts",
    "incident_events": "pk_incident_events",
    "incident_evidence": "pk_evidence_id",
    "incident_timeline": "pk_timeline_id",
    "incident_audit": "pk_audit_id",
    "response_actions": "pk_action_id",
    "response_audit_logs": "pk_log_id",
    "incident_reports": "pk_report_id",
}

OLD_FOREIGN_KEYS = (
    ("events", "fk_events_tenant"),
    ("alerts", "fk_alerts_tenant"),
    ("incidents", "fk_incidents_tenant"),
    ("incident_alerts", "fk_incident_alerts_incident"),
    ("incident_alerts", "fk_incident_alerts_alert"),
    ("incident_events", "fk_incident_events_incident"),
    ("incident_events", "fk_incident_events_event"),
    ("incident_evidence", "fk_incident_evidence_incident"),
    ("incident_timeline", "fk_incident_timeline_incident"),
    ("incident_audit", "fk_incident_audit_incident"),
    ("response_actions", "fk_response_actions_tenant"),
    ("response_actions", "fk_response_actions_alert"),
    ("response_audit_logs", "fk_response_audit_action"),
    ("incident_reports", "fk_incident_reports_tenant"),
    ("incident_reports", "fk_incident_reports_alert"),
    ("incident_reports", "fk_incident_reports_incident"),
)


def _validate_mappings() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1
                FROM sentinel_registry.tenant_metadata
                WHERE tenant_uuid IS NULL
            ) THEN
                RAISE EXCEPTION
                    'tenant UUID conversion requires explicit mapping for every tenant';
            END IF;

            IF EXISTS (
                SELECT 1
                FROM sentinel_registry.tenant_metadata
                GROUP BY tenant_uuid
                HAVING COUNT(*) > 1
            ) THEN
                RAISE EXCEPTION 'tenant UUID mapping is not unique';
            END IF;
        END $$;
        """
    )


def _populate_child_columns() -> None:
    for table in CHILD_TABLES:
        op.add_column(table, sa.Column("legacy_tenant_id", sa.Text(), nullable=True))
        op.add_column(
            table,
            sa.Column("tenant_uuid", postgresql.UUID(as_uuid=True), nullable=True),
        )
        op.execute(
            sa.text(
                f"UPDATE public.{table} AS child "
                "SET legacy_tenant_id = child.tenant_id, "
                "tenant_uuid = registry.tenant_uuid "
                "FROM sentinel_registry.tenant_metadata AS registry "
                "WHERE child.tenant_id = registry.legacy_tenant_id"
            )
        )
        op.alter_column(table, "legacy_tenant_id", nullable=False)
        op.execute(
            sa.text(
                f"DO $$ BEGIN "
                f"IF EXISTS (SELECT 1 FROM public.{table} WHERE tenant_uuid IS NULL) THEN "
                f"RAISE EXCEPTION 'unmapped tenant rows in {table}'; END IF; "
                "END $$;"
            )
        )


def _drop_old_constraints() -> None:
    for table, name in OLD_INDEXES.items():
        for index_name in name:
            op.drop_index(index_name, table_name=table)
    for table, name in OLD_FOREIGN_KEYS:
        op.drop_constraint(name, table, type_="foreignkey")
    for table, name in OLD_PRIMARY_KEYS.items():
        op.drop_constraint(name, table, type_="primary")
    op.drop_constraint("pk_tenant_metadata", "tenant_metadata", type_="primary", schema="sentinel_registry")


def _rename_columns() -> None:
    op.drop_column("tenant_metadata", "tenant_id", schema="sentinel_registry")
    op.alter_column(
        "tenant_metadata",
        "tenant_uuid",
        new_column_name="tenant_id",
        nullable=False,
        schema="sentinel_registry",
    )
    for table in CHILD_TABLES:
        op.drop_column(table, "tenant_id")
        op.alter_column(table, "tenant_uuid", new_column_name="tenant_id", nullable=False)


def _create_new_constraints() -> None:
    op.create_primary_key("pk_tenant_metadata", "tenant_metadata", ["tenant_id"], schema="sentinel_registry")
    for table, name, column in (
        ("events", "pk_event_id", "event_id"),
        ("alerts", "pk_alert_id", "alert_id"),
        ("incidents", "pk_incident_id", "incident_id"),
        ("incident_evidence", "pk_evidence_id", "evidence_id"),
        ("incident_timeline", "pk_timeline_id", "timeline_id"),
        ("incident_audit", "pk_audit_id", "audit_id"),
        ("response_actions", "pk_action_id", "action_id"),
        ("response_audit_logs", "pk_log_id", "log_id"),
        ("incident_reports", "pk_report_id", "report_id"),
    ):
        op.create_primary_key(name, table, ["tenant_id", column])
    op.create_primary_key("pk_incident_alerts", "incident_alerts", ["tenant_id", "incident_id", "alert_id"])
    op.create_primary_key("pk_incident_events", "incident_events", ["tenant_id", "incident_id", "event_id"])
    op.create_foreign_key(
        "fk_events_tenant", "events", "tenant_metadata", ["tenant_id"], ["tenant_id"],
        source_schema="public", referent_schema="sentinel_registry",
    )
    op.create_foreign_key(
        "fk_alerts_tenant", "alerts", "tenant_metadata", ["tenant_id"], ["tenant_id"],
        source_schema="public", referent_schema="sentinel_registry",
    )
    op.create_foreign_key(
        "fk_incidents_tenant", "incidents", "tenant_metadata", ["tenant_id"], ["tenant_id"],
        source_schema="public", referent_schema="sentinel_registry",
    )
    for table, parent, child_cols, parent_cols, name in (
        ("incident_alerts", "incidents", ["tenant_id", "incident_id"], ["tenant_id", "incident_id"], "fk_incident_alerts_incident"),
        ("incident_alerts", "alerts", ["tenant_id", "alert_id"], ["tenant_id", "alert_id"], "fk_incident_alerts_alert"),
        ("incident_events", "incidents", ["tenant_id", "incident_id"], ["tenant_id", "incident_id"], "fk_incident_events_incident"),
        ("incident_events", "events", ["tenant_id", "event_id"], ["tenant_id", "event_id"], "fk_incident_events_event"),
        ("incident_evidence", "incidents", ["tenant_id", "incident_id"], ["tenant_id", "incident_id"], "fk_incident_evidence_incident"),
        ("incident_timeline", "incidents", ["tenant_id", "incident_id"], ["tenant_id", "incident_id"], "fk_incident_timeline_incident"),
        ("incident_audit", "incidents", ["tenant_id", "incident_id"], ["tenant_id", "incident_id"], "fk_incident_audit_incident"),
        ("response_audit_logs", "response_actions", ["tenant_id", "action_id"], ["tenant_id", "action_id"], "fk_response_audit_action"),
        ("incident_reports", "alerts", ["tenant_id", "alert_id"], ["tenant_id", "alert_id"], "fk_incident_reports_alert"),
        ("incident_reports", "incidents", ["tenant_id", "incident_id"], ["tenant_id", "incident_id"], "fk_incident_reports_incident"),
    ):
        op.create_foreign_key(
            name, table, parent, child_cols, parent_cols,
            source_schema="public", referent_schema="public",
        )
    op.create_foreign_key(
        "fk_response_actions_tenant", "response_actions", "tenant_metadata",
        ["tenant_id"], ["tenant_id"], source_schema="public", referent_schema="sentinel_registry",
    )
    op.create_foreign_key(
        "fk_response_actions_alert", "response_actions", "alerts",
        ["tenant_id", "alert_id"], ["tenant_id", "alert_id"], source_schema="public", referent_schema="public",
    )
    op.create_foreign_key(
        "fk_incident_reports_tenant", "incident_reports", "tenant_metadata",
        ["tenant_id"], ["tenant_id"], source_schema="public", referent_schema="sentinel_registry",
    )
    for table, column, name in (
        ("events", "timestamp", "ix_events_tenant_timestamp"),
        ("events", "source", "ix_events_tenant_source"),
        ("events", "event_type", "ix_events_tenant_event_type"),
        ("events", "user_id", "ix_events_tenant_user"),
        ("events", "ip_address", "ix_events_tenant_ip"),
        ("alerts", "status", "ix_alerts_tenant_status"),
        ("alerts", "severity", "ix_alerts_tenant_severity"),
        ("alerts", "primary_entity_id", "ix_alerts_tenant_entity"),
        ("incidents", "status", "ix_incidents_tenant_status"),
        ("incidents", "severity", "ix_incidents_tenant_severity"),
        ("incidents", "owner", "ix_incidents_tenant_owner"),
        ("incident_alerts", "alert_id", "ix_incident_alerts_tenant_alert"),
        ("incident_events", "event_id", "ix_incident_events_tenant_event"),
        ("incident_evidence", "incident_id", "ix_incident_evidence_tenant_incident"),
        ("incident_timeline", "incident_id", "ix_incident_timeline_tenant_incident"),
        ("incident_audit", "incident_id", "ix_incident_audit_tenant_incident"),
        ("incident_reports", "incident_id", "ix_incident_reports_tenant_incident"),
    ):
        op.create_index(name, table, ["tenant_id", column])


def upgrade() -> None:
    _validate_mappings()
    _populate_child_columns()
    _drop_old_constraints()
    _rename_columns()
    _create_new_constraints()


def downgrade() -> None:
    raise RuntimeError(
        "Tenant UUID conversion downgrade is intentionally blocked; restore the pre-migration backup."
    )
