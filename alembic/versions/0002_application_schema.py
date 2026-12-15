"""Create the tenant-aware PostgreSQL application schema.

This migration adds persistence tables only. It intentionally does not add
Row-Level Security policies or alter application repositories; those belong to
the following security and repository phases.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "0002_application_schema"
down_revision: Union[str, None] = "0001_database_foundation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TENANT_ID = sa.String(64)
TIMESTAMP = sa.DateTime(timezone=True)
JSON = postgresql.JSONB(astext_type=sa.Text())


def _tenant_pk(name: str, tenant_column: str = "tenant_id") -> sa.PrimaryKeyConstraint:
    return sa.PrimaryKeyConstraint(tenant_column, name, name=f"pk_{name}")


def upgrade() -> None:
    op.create_table(
        "tenant_metadata",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("created_at", TIMESTAMP, nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", name="pk_tenant_metadata"),
    )

    op.create_table(
        "events",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("event_id", sa.Text(), nullable=False),
        sa.Column("timestamp", TIMESTAMP, nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text()),
        sa.Column("account_id", sa.Text()),
        sa.Column("device_id", sa.Text()),
        sa.Column("ip_address", sa.Text()),
        sa.Column("location", sa.Text()),
        sa.Column("amount", sa.Double()),
        sa.Column("action", sa.Text()),
        sa.Column("risk_score", sa.Double(), nullable=False, server_default="0"),
        sa.Column("severity", sa.Text(), nullable=False, server_default="INFO"),
        sa.Column("status", sa.Text(), nullable=False, server_default="NEW"),
        sa.Column("metadata", JSON, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", TIMESTAMP, nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant_metadata.tenant_id"], name="fk_events_tenant"
        ),
        _tenant_pk("event_id"),
    )

    op.create_table(
        "alerts",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("alert_id", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Double(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("created_at", TIMESTAMP, nullable=False),
        sa.Column("updated_at", TIMESTAMP, nullable=False),
        sa.Column("primary_entity_id", sa.Text(), nullable=False),
        sa.Column("primary_entity_type", sa.Text(), nullable=False),
        sa.Column("related_event_ids", JSON, nullable=False),
        sa.Column("detection_summary", sa.Text()),
        sa.Column("behavioral_summary", sa.Text()),
        sa.Column("risk_factors", JSON),
        sa.Column("explanation_summary", sa.Text()),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant_metadata.tenant_id"], name="fk_alerts_tenant"
        ),
        _tenant_pk("alert_id"),
    )

    op.create_table(
        "incidents",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("incident_id", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("severity", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Double(), nullable=False),
        sa.Column("owner", sa.Text()),
        sa.Column("created_at", TIMESTAMP, nullable=False),
        sa.Column("updated_at", TIMESTAMP, nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant_metadata.tenant_id"], name="fk_incidents_tenant"
        ),
        _tenant_pk("incident_id"),
    )

    op.create_table(
        "incident_alerts",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("incident_id", sa.Text(), nullable=False),
        sa.Column("alert_id", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"],
            ["incidents.tenant_id", "incidents.incident_id"],
            name="fk_incident_alerts_incident",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "alert_id"],
            ["alerts.tenant_id", "alerts.alert_id"],
            name="fk_incident_alerts_alert",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "incident_id", "alert_id", name="pk_incident_alerts"),
    )

    op.create_table(
        "incident_events",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("incident_id", sa.Text(), nullable=False),
        sa.Column("event_id", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"],
            ["incidents.tenant_id", "incidents.incident_id"],
            name="fk_incident_events_incident",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "event_id"],
            ["events.tenant_id", "events.event_id"],
            name="fk_incident_events_event",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "incident_id", "event_id", name="pk_incident_events"),
    )

    op.create_table(
        "incident_evidence",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("evidence_id", sa.Text(), nullable=False),
        sa.Column("incident_id", sa.Text(), nullable=False),
        sa.Column("evidence_type", sa.Text(), nullable=False),
        sa.Column("record_id", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("created_at", TIMESTAMP, nullable=False),
        sa.Column("created_by", sa.Text()),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"],
            ["incidents.tenant_id", "incidents.incident_id"],
            name="fk_incident_evidence_incident",
        ),
        _tenant_pk("evidence_id"),
    )

    op.create_table(
        "incident_timeline",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("timeline_id", sa.Text(), nullable=False),
        sa.Column("incident_id", sa.Text(), nullable=False),
        sa.Column("timestamp", TIMESTAMP, nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("actor", sa.Text()),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"],
            ["incidents.tenant_id", "incidents.incident_id"],
            name="fk_incident_timeline_incident",
        ),
        _tenant_pk("timeline_id"),
    )

    op.create_table(
        "incident_audit",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("audit_id", sa.Text(), nullable=False),
        sa.Column("incident_id", sa.Text(), nullable=False),
        sa.Column("timestamp", TIMESTAMP, nullable=False),
        sa.Column("actor", sa.Text()),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("field_name", sa.Text()),
        sa.Column("previous_value", sa.Text()),
        sa.Column("new_value", sa.Text()),
        sa.Column("reason", sa.Text()),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"],
            ["incidents.tenant_id", "incidents.incident_id"],
            name="fk_incident_audit_incident",
        ),
        _tenant_pk("audit_id"),
    )

    op.create_table(
        "response_actions",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("action_id", sa.Text(), nullable=False),
        sa.Column("alert_id", sa.Text()),
        sa.Column("action_type", sa.Text()),
        sa.Column("target_entity", sa.Text()),
        sa.Column("reason", sa.Text()),
        sa.Column("risk_score", sa.Double()),
        sa.Column("severity", sa.Text()),
        sa.Column("status", sa.Text()),
        sa.Column("created_at", TIMESTAMP),
        sa.Column("simulated", sa.Boolean(), nullable=False),
        sa.Column("requires_approval", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant_metadata.tenant_id"], name="fk_response_actions_tenant"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "alert_id"],
            ["alerts.tenant_id", "alerts.alert_id"],
            name="fk_response_actions_alert",
        ),
        _tenant_pk("action_id"),
    )

    op.create_table(
        "response_audit_logs",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("log_id", sa.Text(), nullable=False),
        sa.Column("action_id", sa.Text(), nullable=False),
        sa.Column("timestamp", TIMESTAMP, nullable=False),
        sa.Column("prev_status", sa.Text()),
        sa.Column("new_status", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text()),
        sa.ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["response_actions.tenant_id", "response_actions.action_id"],
            name="fk_response_audit_action",
        ),
        _tenant_pk("log_id"),
    )

    op.create_table(
        "incident_reports",
        sa.Column("tenant_id", TENANT_ID, nullable=False),
        sa.Column("report_id", sa.Text(), nullable=False),
        sa.Column("alert_id", sa.Text()),
        sa.Column("incident_id", sa.Text()),
        sa.Column("generated_at", TIMESTAMP),
        sa.Column("title", sa.Text()),
        sa.Column("severity", sa.Text()),
        sa.Column("risk_score", sa.Double()),
        sa.Column("filepath", sa.Text()),
        sa.Column("full_json", JSON),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant_metadata.tenant_id"], name="fk_incident_reports_tenant"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "alert_id"],
            ["alerts.tenant_id", "alerts.alert_id"],
            name="fk_incident_reports_alert",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"],
            ["incidents.tenant_id", "incidents.incident_id"],
            name="fk_incident_reports_incident",
        ),
        _tenant_pk("report_id"),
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


def downgrade() -> None:
    for name in (
        "ix_incident_reports_tenant_incident",
        "ix_incident_audit_tenant_incident",
        "ix_incident_timeline_tenant_incident",
        "ix_incident_evidence_tenant_incident",
        "ix_incident_events_tenant_event",
        "ix_incident_alerts_tenant_alert",
        "ix_incidents_tenant_owner",
        "ix_incidents_tenant_severity",
        "ix_incidents_tenant_status",
        "ix_alerts_tenant_entity",
        "ix_alerts_tenant_severity",
        "ix_alerts_tenant_status",
        "ix_events_tenant_ip",
        "ix_events_tenant_user",
        "ix_events_tenant_event_type",
        "ix_events_tenant_source",
        "ix_events_tenant_timestamp",
    ):
        op.drop_index(name)
    for table in (
        "incident_reports",
        "response_audit_logs",
        "response_actions",
        "incident_audit",
        "incident_timeline",
        "incident_evidence",
        "incident_events",
        "incident_alerts",
        "incidents",
        "alerts",
        "events",
        "tenant_metadata",
    ):
        op.drop_table(table)
