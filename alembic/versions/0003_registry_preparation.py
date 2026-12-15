"""Prepare the existing Phase 2B registry for UUID tenant migration.

This revision preserves the original tenant identifier and moves the existing
registry table into the protected schema. Existing rows remain suspended until
an explicit UUID/ownership mapping is supplied before the conversion revision.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "0003_registry_preparation"
down_revision: Union[str, None] = "0002_application_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("CREATE SCHEMA IF NOT EXISTS sentinel_registry")
    op.add_column(
        "tenant_metadata",
        sa.Column("legacy_tenant_id", sa.Text(), nullable=True),
    )
    op.add_column(
        "tenant_metadata",
        sa.Column("tenant_uuid", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "tenant_metadata",
        sa.Column("status", sa.Text(), nullable=False, server_default="SUSPENDED"),
    )
    op.add_column(
        "tenant_metadata",
        sa.Column(
            "suspended_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.add_column("tenant_metadata", sa.Column("deleted_at", sa.DateTime(timezone=True)))
    op.execute(
        "UPDATE public.tenant_metadata "
        "SET legacy_tenant_id = tenant_id "
        "WHERE legacy_tenant_id IS NULL"
    )
    op.execute(
        "UPDATE public.tenant_metadata "
        "SET suspended_at = created_at "
        "WHERE status = 'SUSPENDED' AND suspended_at IS NULL"
    )
    op.alter_column("tenant_metadata", "legacy_tenant_id", nullable=False)
    op.create_check_constraint(
        "ck_tenant_metadata_status",
        "tenant_metadata",
        "status IN ('ACTIVE', 'SUSPENDED', 'DELETED')",
    )
    op.create_check_constraint(
        "ck_tenant_metadata_status_timestamps",
        "tenant_metadata",
        "(status = 'ACTIVE' AND suspended_at IS NULL AND deleted_at IS NULL) "
        "OR (status = 'SUSPENDED' AND suspended_at IS NOT NULL AND deleted_at IS NULL) "
        "OR (status = 'DELETED' AND deleted_at IS NOT NULL)",
    )
    op.create_unique_constraint(
        "uq_tenant_metadata_legacy_tenant_id",
        "tenant_metadata",
        ["legacy_tenant_id"],
    )
    op.execute(
        "ALTER TABLE public.tenant_metadata "
        "SET SCHEMA sentinel_registry"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE sentinel_registry.tenant_metadata "
        "SET SCHEMA public"
    )
    op.drop_constraint(
        "uq_tenant_metadata_legacy_tenant_id",
        "tenant_metadata",
        type_="unique",
    )
    op.drop_constraint("ck_tenant_metadata_status_timestamps", "tenant_metadata", type_="check")
    op.drop_constraint("ck_tenant_metadata_status", "tenant_metadata", type_="check")
    op.drop_column("tenant_metadata", "deleted_at")
    op.drop_column("tenant_metadata", "suspended_at")
    op.drop_column("tenant_metadata", "status")
    op.drop_column("tenant_metadata", "tenant_uuid")
    op.drop_column("tenant_metadata", "legacy_tenant_id")
    op.execute("DROP SCHEMA IF EXISTS sentinel_registry")
