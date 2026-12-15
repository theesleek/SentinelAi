"""Create trusted issuers, identity mappings, audit, and registry functions.

Database roles must be provisioned by the database operator before this
revision runs. The runtime role receives only schema usage and approved
function execution; it does not receive direct registry table access.

This revision is intentionally forward-only. Recovery from this revision
requires restoring a pre-0005 database backup; it must not be downgraded by
partially dropping registry objects or grants.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "0005_registry_controls"
down_revision: Union[str, None] = "0004_tenant_uuid_conversion"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_REQUIRED_ROLES = (
    "sentinel_registry_table_owner",
    "sentinel_registry_function_owner",
    "sentinel_schema_owner",
    "sentinel_runtime",
    "sentinel_admin",
)


def _require_roles() -> None:
    role_list = ", ".join(repr(role) for role in _REQUIRED_ROLES)
    op.execute(
        f"""
        DO $$
        DECLARE missing_role TEXT;
        BEGIN
            SELECT role_name INTO missing_role
            FROM unnest(ARRAY[{role_list}]::TEXT[]) AS required(role_name)
            WHERE NOT EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles r
                WHERE r.rolname = required.role_name
            )
            LIMIT 1;
            IF missing_role IS NOT NULL THEN
                RAISE EXCEPTION 'required database role is missing: %', missing_role;
            END IF;
        END $$;
        """
    )


def upgrade() -> None:
    _require_roles()
    op.create_table(
        "trusted_issuers",
        sa.Column("issuer", sa.Text(collation="C"), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("disabled_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("issuer", name="pk_trusted_issuers"),
        schema="sentinel_registry",
    )
    op.create_table(
        "tenant_identities",
        sa.Column("identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("issuer", sa.Text(collation="C"), nullable=False),
        sa.Column("subject_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("last_seen_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["sentinel_registry.tenant_metadata.tenant_id"],
            name="fk_tenant_identities_tenant",
        ),
        sa.PrimaryKeyConstraint("identity_id", name="pk_tenant_identities"),
        sa.UniqueConstraint("issuer", "subject_hash", name="uq_tenant_identities_issuer_hash"),
        sa.UniqueConstraint("tenant_id", "identity_id", name="uq_tenant_identities_tenant_identity"),
        sa.CheckConstraint("subject_hash ~ '^[0-9a-f]{64}$'", name="ck_tenant_identities_subject_hash"),
        schema="sentinel_registry",
    )
    op.create_table(
        "tenant_provisioning_audit",
        sa.Column("audit_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("issuer", sa.Text(collation="C"), nullable=False),
        sa.Column("subject_hash", sa.Text(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("actor_type", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "identity_id"],
            ["sentinel_registry.tenant_identities.tenant_id", "sentinel_registry.tenant_identities.identity_id"],
            name="fk_provisioning_audit_identity",
        ),
        sa.PrimaryKeyConstraint("audit_id", name="pk_tenant_provisioning_audit"),
        sa.CheckConstraint(
            "event_type IN ('TENANT_PROVISIONED', 'IDENTITY_LINKED')",
            name="ck_provisioning_audit_event_type",
        ),
        sa.CheckConstraint(
            "actor_type IN ('SYSTEM_PROVISIONING', 'ADMIN', 'MIGRATION')",
            name="ck_provisioning_audit_actor_type",
        ),
        sa.CheckConstraint(
            "subject_hash ~ '^[0-9a-f]{64}$'",
            name="ck_provisioning_audit_subject_hash",
        ),
        schema="sentinel_registry",
    )
    op.create_index(
        "ix_tenant_identities_tenant",
        "tenant_identities",
        ["tenant_id"],
        schema="sentinel_registry",
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION sentinel_registry.issuer_has_forbidden_whitespace(
            p_issuer TEXT
        ) RETURNS BOOLEAN
        LANGUAGE plpgsql
        IMMUTABLE
        RETURNS NULL ON NULL INPUT
        SET search_path = pg_catalog, sentinel_registry
        AS $$
        BEGIN
            RETURN EXISTS (
                SELECT 1
                FROM unnest(ARRAY[
                    chr(9), chr(10), chr(11), chr(12), chr(13),
                    chr(32), chr(133), chr(160), chr(5760),
                    chr(8192), chr(8193), chr(8194), chr(8195),
                    chr(8196), chr(8197), chr(8198), chr(8199),
                    chr(8200), chr(8201), chr(8202), chr(8232),
                    chr(8233), chr(8239), chr(8287), chr(12288)
                ]::TEXT[]) AS whitespace(value)
                WHERE strpos(p_issuer, whitespace.value) > 0
            );
        END;
        $$;
        """
    )
    op.execute(
        """
        ALTER TABLE sentinel_registry.trusted_issuers
        ADD CONSTRAINT ck_trusted_issuers_value
        CHECK (
            issuer <> '' AND
            NOT sentinel_registry.issuer_has_forbidden_whitespace(issuer)
        );
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION sentinel_registry.tenant_is_active(
            p_tenant_id UUID
        ) RETURNS BOOLEAN
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, sentinel_registry
        AS $$
            SELECT CASE
                WHEN p_tenant_id IS NULL THEN FALSE
                ELSE EXISTS (
                    SELECT 1
                    FROM sentinel_registry.tenant_metadata AS tm
                    WHERE tm.tenant_id = p_tenant_id
                      AND tm.status = 'ACTIVE'
                      AND tm.suspended_at IS NULL
                      AND tm.deleted_at IS NULL
                )
            END;
        $$;
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION sentinel_registry.resolve_or_provision_tenant(
            p_issuer TEXT,
            p_subject_hash TEXT
        ) RETURNS UUID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, sentinel_registry
        AS $$
        DECLARE
            v_tenant_id UUID;
            v_identity_id UUID;
        BEGIN
            IF p_issuer IS NULL OR p_issuer = ''
               OR sentinel_registry.issuer_has_forbidden_whitespace(p_issuer) THEN
                RAISE EXCEPTION 'issuer is invalid';
            END IF;
            IF p_subject_hash IS NULL
               OR octet_length(p_subject_hash) <> 64
               OR length(p_subject_hash) <> 64
               OR p_subject_hash !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'subject hash is invalid';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM sentinel_registry.trusted_issuers
                WHERE issuer = p_issuer AND enabled
            ) THEN
                RAISE EXCEPTION 'issuer is not trusted';
            END IF;

            SELECT ti.tenant_id INTO v_tenant_id
            FROM sentinel_registry.tenant_identities ti
            WHERE ti.issuer = p_issuer
              AND ti.subject_hash = p_subject_hash;
            IF FOUND THEN
                IF NOT sentinel_registry.tenant_is_active(v_tenant_id) THEN
                    RAISE EXCEPTION 'tenant is not active';
                END IF;
                RETURN v_tenant_id;
            END IF;

            v_tenant_id := gen_random_uuid();
            v_identity_id := gen_random_uuid();
            BEGIN
                INSERT INTO sentinel_registry.tenant_metadata
                    (tenant_id, legacy_tenant_id, status, suspended_at, created_at)
                VALUES (v_tenant_id, v_tenant_id::TEXT, 'ACTIVE', NULL, CURRENT_TIMESTAMP);
                INSERT INTO sentinel_registry.tenant_identities
                    (identity_id, tenant_id, issuer, subject_hash)
                VALUES (v_identity_id, v_tenant_id, p_issuer, p_subject_hash);
            EXCEPTION WHEN unique_violation THEN
                SELECT ti.tenant_id INTO v_tenant_id
                FROM sentinel_registry.tenant_identities ti
                WHERE ti.issuer = p_issuer
                  AND ti.subject_hash = p_subject_hash;
                IF FOUND AND sentinel_registry.tenant_is_active(v_tenant_id) THEN
                    RETURN v_tenant_id;
                END IF;
                RAISE;
            END;

            INSERT INTO sentinel_registry.tenant_provisioning_audit
                (audit_id, tenant_id, identity_id, event_type, issuer,
                 subject_hash, actor_type)
            VALUES
                (gen_random_uuid(), v_tenant_id, v_identity_id,
                 'TENANT_PROVISIONED', p_issuer, p_subject_hash,
                 'SYSTEM_PROVISIONING');
            RETURN v_tenant_id;
        END;
        $$;
        """
    )
    op.execute(
        """
        ALTER TABLE sentinel_registry.tenant_metadata
        OWNER TO sentinel_registry_table_owner;
        ALTER TABLE sentinel_registry.trusted_issuers
        OWNER TO sentinel_registry_table_owner;
        ALTER TABLE sentinel_registry.tenant_identities
        OWNER TO sentinel_registry_table_owner;
        ALTER TABLE sentinel_registry.tenant_provisioning_audit
        OWNER TO sentinel_registry_table_owner;
        ALTER FUNCTION sentinel_registry.issuer_has_forbidden_whitespace(TEXT)
        OWNER TO sentinel_registry_function_owner;
        ALTER FUNCTION sentinel_registry.tenant_is_active(UUID)
        OWNER TO sentinel_registry_function_owner;
        ALTER FUNCTION sentinel_registry.resolve_or_provision_tenant(TEXT, TEXT)
        OWNER TO sentinel_registry_function_owner;
        REVOKE ALL ON SCHEMA sentinel_registry FROM PUBLIC;
        REVOKE ALL ON ALL TABLES IN SCHEMA sentinel_registry FROM PUBLIC;
        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sentinel_registry FROM PUBLIC;
        GRANT USAGE ON SCHEMA sentinel_registry
            TO sentinel_runtime, sentinel_registry_function_owner,
               sentinel_registry_table_owner;
        GRANT SELECT ON sentinel_registry.tenant_metadata,
            sentinel_registry.tenant_identities,
            sentinel_registry.trusted_issuers
            TO sentinel_registry_function_owner;
        GRANT INSERT ON sentinel_registry.tenant_metadata,
            sentinel_registry.tenant_identities,
            sentinel_registry.tenant_provisioning_audit
            TO sentinel_registry_function_owner;
        GRANT EXECUTE ON FUNCTION sentinel_registry.resolve_or_provision_tenant(TEXT, TEXT)
            TO sentinel_runtime;
        GRANT EXECUTE ON FUNCTION sentinel_registry.tenant_is_active(UUID)
            TO sentinel_runtime;
        """
    )


def downgrade() -> None:
    raise RuntimeError(
        "Registry controls downgrade is intentionally blocked; restore the pre-0005 backup."
    )
