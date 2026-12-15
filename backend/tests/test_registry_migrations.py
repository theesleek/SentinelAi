from pathlib import Path
import importlib.util

import pytest


ROOT = Path(__file__).parents[2]
MIGRATION_DIR = ROOT / "alembic" / "versions"


def _source(name: str) -> str:
    return (MIGRATION_DIR / name).read_text(encoding="utf-8")


def _load_migration(name: str):
    path = MIGRATION_DIR / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_registry_migrations_have_ordered_revision_chain():
    preparation = _source("0003_registry_preparation.py")
    conversion = _source("0004_tenant_uuid_conversion.py")
    controls = _source("0005_registry_controls.py")

    assert 'revision: str = "0003_registry_preparation"' in preparation
    assert 'down_revision: Union[str, None] = "0002_application_schema"' in preparation
    assert 'revision: str = "0004_tenant_uuid_conversion"' in conversion
    assert 'down_revision: Union[str, None] = "0003_registry_preparation"' in conversion
    assert 'revision: str = "0005_registry_controls"' in controls
    assert 'down_revision: Union[str, None] = "0004_tenant_uuid_conversion"' in controls


def test_conversion_preserves_legacy_ids_and_aborts_unmapped_data():
    preparation = _source("0003_registry_preparation.py")
    conversion = _source("0004_tenant_uuid_conversion.py")

    assert "legacy_tenant_id" in preparation
    assert "tenant_uuid" in preparation
    assert "SET SCHEMA sentinel_registry" in preparation
    assert "tenant_uuid IS NULL" in conversion
    assert "requires explicit mapping" in conversion
    assert "unmapped tenant rows" in conversion
    assert "tenant_id" in conversion


def test_all_relationship_tables_are_converted_with_composite_constraints():
    conversion = _source("0004_tenant_uuid_conversion.py")
    for table in (
        "incident_alerts",
        "incident_events",
        "incident_evidence",
        "incident_timeline",
        "incident_audit",
        "response_actions",
        "response_audit_logs",
        "incident_reports",
    ):
        assert f'"{table}"' in conversion
    assert "create_foreign_key" in conversion
    assert "[\"tenant_id\", \"incident_id\"]" in conversion
    assert "[\"tenant_id\", \"alert_id\"]" in conversion


def test_registry_controls_define_hash_validation_allowlist_and_audit_contract():
    controls = _source("0005_registry_controls.py")

    assert "trusted_issuers" in controls
    assert "tenant_identities" in controls
    assert "tenant_provisioning_audit" in controls
    assert "issuer_has_forbidden_whitespace" in controls
    assert 'sa.Column("subject_hash", sa.Text()' in controls
    assert "octet_length(p_subject_hash) <> 64" in controls
    assert "tenant_id, identity_id" in controls
    assert "TENANT_PROVISIONED" in controls
    assert "legacy_tenant_id" in controls
    assert "v_tenant_id::TEXT" in controls
    assert "suspended_at, created_at" in controls
    assert "REVOKE ALL ON SCHEMA sentinel_registry FROM PUBLIC" in controls
    assert "REVOKE ALL ON ALL TABLES IN SCHEMA sentinel_registry FROM PUBLIC" in controls
    assert "sentinel_registry_table_owner" in controls
    assert "GRANT EXECUTE ON FUNCTION sentinel_registry.resolve_or_provision_tenant" in controls


def test_tenant_rls_revision_covers_only_application_tables():
    rls = _source("0006_tenant_rls.py")

    assert 'revision: str = "0006_tenant_rls"' in rls
    assert 'down_revision: Union[str, None] = "0005_registry_controls"' in rls
    assert "sentinel_current_tenant_id" in rls
    assert "FORCE ROW LEVEL SECURITY" in rls
    assert "USING (tenant_id = public.sentinel_current_tenant_id())" in rls
    assert "WITH CHECK (tenant_id = public.sentinel_current_tenant_id())" in rls
    for table in (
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
    ):
        assert f'"{table}"' in rls


def test_registry_controls_downgrade_is_explicitly_forward_only():
    migration = _load_migration("0005_registry_controls.py")

    with pytest.raises(RuntimeError, match="pre-0005 backup"):
        migration.downgrade()

    source = _source("0005_registry_controls.py")
    assert "intentionally forward-only" in source
    assert "op.drop_table" not in source
