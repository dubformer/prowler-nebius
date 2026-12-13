import importlib
import json
import pathlib
from types import SimpleNamespace

import pytest
import tomllib
from conftest import OTHER_PROJECT, PROJECT, REGION, TENANT, build_api, res

from prowler_nebius.exceptions import NebiusNoProjectsError, NebiusTenantError
from prowler_nebius.nebius_provider import NebiusProvider

ROOT = pathlib.Path(__file__).resolve().parent.parent


def make(api=None, **kwargs):
    return NebiusProvider(
        api=api or build_api(),
        config_content={"x": 1},
        mutelist_content={"Accounts": {}},
        **kwargs,
    )


class TestIdentity:
    def test_single_active_tenant_is_chosen(self):
        provider = make()
        assert provider.identity.tenant_id == TENANT
        assert provider.identity.tenant_name == "acme"
        assert provider.identity.principal == "auditor@example.com"
        assert provider.identity.principal_type == "user"
        assert set(provider.identity.projects) == {PROJECT, OTHER_PROJECT}
        assert provider.identity.projects[PROJECT].region == REGION

    def test_several_active_tenants_need_tenant_id(self):
        api = build_api().add(
            "tenants", "", res("tenant-e00second", "second", parent="root")
        )
        with pytest.raises(NebiusTenantError, match="several active tenants"):
            make(api)
        assert make(api, tenant_id=TENANT).identity.tenant_id == TENANT

    def test_unknown_tenant(self):
        with pytest.raises(NebiusTenantError, match="not visible"):
            make(tenant_id="tenant-missing")

    def test_project_filter(self):
        provider = make(project_ids=[PROJECT, "project-missing"])
        assert list(provider.identity.projects) == [PROJECT]
        with pytest.raises(NebiusNoProjectsError):
            make(project_ids=["project-missing"])

    def test_suspended_projects_are_skipped(self):
        api = build_api().add(
            "projects",
            TENANT,
            res(
                "project-e00gone",
                "gone",
                parent=TENANT,
                status={"suspension_state": "SUSPENDED"},
            ),
        )
        assert "project-e00gone" not in make(api).identity.projects

    def test_service_account_principal(self):
        api = build_api()
        api._whoami = {
            "service_account_profile": {
                "info": {"metadata": {"id": "serviceaccount-scanner"}}
            }
        }
        provider = make(api)
        assert provider.identity.principal == "serviceaccount-scanner"
        assert provider.identity.principal_type == "service_account"


class TestContract:
    def test_output_fields(self):
        provider = make()
        finding = SimpleNamespace(
            resource_name="web", resource_id="computeinstance-web", region=REGION
        )
        data = provider.get_finding_output_data(finding)
        assert data["account_uid"] == TENANT
        assert data["account_name"] == "acme"
        assert data["account_email"] == "auditor@example.com"
        assert data["resource_uid"] == "computeinstance-web"
        assert data["region"] == REGION
        assert provider.get_summary_entity() == ("Tenant", "acme")
        assert provider.get_mutelist_finding_args() == {"tenant_id": TENANT}
        assert TENANT in provider.get_html_assessment_summary()


class TestPackaging:
    def test_prowler_discovers_the_plugin(self):
        from prowler.providers.common.provider import Provider

        assert "nebius" in Provider.get_available_providers()
        assert Provider.get_class("nebius") is NebiusProvider
