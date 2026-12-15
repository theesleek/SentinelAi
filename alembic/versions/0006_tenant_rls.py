"""Enforce transaction-scoped tenant isolation for application tables.

The registry remains protected by its Phase 2C.1 function boundary. This
revision applies RLS only to the Phase 2B tenant-owned application tables.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "0006_tenant_rls"
down_revision: Union[str, None] = "0005_registry_controls"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


TENANT_TABLES = (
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


def _require_runtime_role_is_restricted() -> None:
    op.execute(
        """
        DO $$
        DECLARE
            runtime_is_unsafe BOOLEAN;
            runtime_owns_table BOOLEAN;
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles
                WHERE rolname = 'sentinel_runtime'
            ) THEN
                RAISE EXCEPTION 'sentinel_runtime must exist';
            END IF;

            SELECT NOT EXISTS (
                       SELECT 1
                       FROM pg_catalog.pg_roles
                       WHERE rolname = 'sentinel_runtime'
                   )
                   OR rolsuper
                   OR rolbypassrls
              INTO runtime_is_unsafe
            FROM pg_catalog.pg_roles
            WHERE rolname = 'sentinel_runtime';

            IF runtime_is_unsafe THEN
                RAISE EXCEPTION
                    'sentinel_runtime must exist and must not be SUPERUSER or BYPASSRLS';
            END IF;

            SELECT EXISTS (
                SELECT 1
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
                WHERE n.nspname = 'public'
                  AND c.relname IN (
                      'events', 'alerts', 'incidents', 'incident_alerts',
                      'incident_events', 'incident_evidence', 'incident_timeline',
                      'incident_audit', 'response_actions', 'response_audit_logs',
                      'incident_reports'
                  )
                  AND r.rolname = 'sentinel_runtime'
            ) INTO runtime_owns_table;

            IF runtime_owns_table THEN
                RAISE EXCEPTION
                    'sentinel_runtime must not own tenant application tables';
            END IF;
        END $$;
        """
    )


def upgrade() -> None:
    _require_runtime_role_is_restricted()

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.sentinel_current_tenant_id()
        RETURNS UUID
        LANGUAGE plpgsql
        STABLE
        SECURITY INVOKER
        SET search_path = pg_catalog
        AS $$
        DECLARE
            raw_tenant_id TEXT;
        BEGIN
            raw_tenant_id := current_setting('sentinel.tenant_id', true);
            IF raw_tenant_id IS NULL OR btrim(raw_tenant_id) = '' THEN
                RETURN NULL;
            END IF;
            BEGIN
                RETURN raw_tenant_id::UUID;
            EXCEPTION WHEN invalid_text_representation THEN
                RETURN NULL;
            END;
        END;
        $$;
        """
    )
    op.execute(
        """
        ALTER FUNCTION public.sentinel_current_tenant_id()
            OWNER TO sentinel_registry_function_owner;
        REVOKE ALL ON FUNCTION public.sentinel_current_tenant_id() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION public.sentinel_current_tenant_id()
            TO sentinel_runtime;
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        GRANT USAGE ON SCHEMA public TO sentinel_runtime;
        """
    )

    for table in TENANT_TABLES:
        op.execute(
            f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;"
        )
        op.execute(
            f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY;"
        )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}
                ON public.{table}
                USING (tenant_id = public.sentinel_current_tenant_id())
                WITH CHECK (tenant_id = public.sentinel_current_tenant_id());
            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.{table}
                TO sentinel_runtime;
            """
        )

    op.execute(
        """
        REVOKE ALL ON ALL TABLES IN SCHEMA sentinel_registry FROM sentinel_runtime;
        """
    )


def downgrade() -> None:
    raise RuntimeError(
        "Tenant RLS downgrade is intentionally blocked; restore the pre-migration backup."
    )
