import importlib
from unittest.mock import patch

import pytest


def run(check_id: str) -> dict[str, tuple[str, str]]:
    """Run a check against the scenario of conftest.build_api: resource name -> (status, status_extended)."""
    service = check_id.split("_")[0]
    module = importlib.import_module(
        f"prowler_nebius.services.{service}.{check_id}.{check_id}"
    )
    findings = getattr(module, check_id)().execute()
    return {f.resource_name: (f.status, f.status_extended) for f in findings}


def statuses(check_id: str) -> dict[str, str]:
    return {name: status for name, (status, _) in run(check_id).items()}


@pytest.mark.usefixtures("provider")
class TestCompute:
    def test_public_ip(self):
        assert statuses("compute_instance_public_ip") == {
            "web": "FAIL",
            "db": "PASS",
            "router": "PASS",
        }

    def test_single_network_interface(self):
        assert statuses("compute_instance_single_network_interface") == {
            "web": "PASS",
            "db": "PASS",
            "router": "FAIL",
        }

    def test_disk_encryption(self):
        assert statuses("compute_disk_encryption_enabled") == {
            "web-boot": "PASS",  # Network SSD is always encrypted
            "scratch": "FAIL",  # non-replicated without encryption
            "scratch-enc": "PASS",
            "shared": "FAIL",  # HDD filesystem
        }

    def test_disk_in_use(self):
        assert statuses("compute_disk_in_use") == {
            "web-boot": "PASS",
            "scratch": "FAIL",
            "scratch-enc": "PASS",
        }

    def test_disk_deletion_protection(self):
        assert statuses("compute_disk_deletion_protection_enabled") == {
            "web-boot": "PASS",
            "scratch": "FAIL",
            "scratch-enc": "FAIL",
        }

    def test_cloud_init_secrets(self):
        secret = [{"type": "Generic Password", "line_number": 2, "is_verified": False}]
        with patch(
            "prowler_nebius.services.compute.compute_instance_cloud_init_no_secrets."
            "compute_instance_cloud_init_no_secrets.detect_secrets_scan_batch",
            return_value={1: secret},
        ) as scan:
            result = run("compute_instance_cloud_init_no_secrets")
        assert scan.call_args.args[0] == {1: "#cloud-config\npassword: hunter2\n"}
        assert result["db"][0] == "FAIL"
        assert "Generic Password on line 2" in result["db"][1]
        assert result["web"][0] == "PASS"

    def test_cloud_init_is_masked_in_reports(self):
        module = importlib.import_module(
            "prowler_nebius.services.compute.compute_instance_public_ip.compute_instance_public_ip"
        )
        findings = module.compute_instance_public_ip().execute()
        db = next(f for f in findings if f.resource_name == "db")
        assert "hunter2" not in str(db.resource)

    def test_cloud_init_scan_error_is_manual(self):
        from prowler.lib.utils.utils import SecretsScanError

        with patch(
            "prowler_nebius.services.compute.compute_instance_cloud_init_no_secrets."
            "compute_instance_cloud_init_no_secrets.detect_secrets_scan_batch",
            side_effect=SecretsScanError("no scanner"),
        ):
            result = statuses("compute_instance_cloud_init_no_secrets")
        assert result == {"web": "PASS", "db": "MANUAL", "router": "PASS"}


@pytest.mark.usefixtures("provider")
class TestVPC:
    def test_ssh_from_internet(self):
        # The unused group is skipped; the default group is used by db (interface without a group) and allows all.
        assert statuses("vpc_security_group_ssh_access_from_the_internet_allowed") == {
            "app": "FAIL",
            "default-sg": "FAIL",
        }

    def test_rdp_from_internet(self):
        # app allows RDP only from an office address
        assert statuses("vpc_security_group_rdp_access_from_the_internet_allowed") == {
            "app": "PASS",
            "default-sg": "FAIL",
        }

    def test_all_ports_from_internet(self):
        assert statuses(
            "vpc_security_group_allow_ingress_from_internet_to_all_ports"
        ) == {
            "app": "PASS",
            "default-sg": "FAIL",
        }

    def test_any_port_from_internet(self):
        result = run("vpc_security_group_allow_ingress_from_internet_to_any_port")
        assert result["app"][0] == "FAIL"
        assert (
            "https (TCP 443)" in result["app"][1] and "internal" not in result["app"][1]
        )
        assert result["default-sg"][0] == "FAIL"

    def test_default_group_in_use(self):
        result = run("vpc_security_group_default_not_in_use")
        assert result == {
            "default-sg": (
                "FAIL",
                "Default security group default-sg is used by instance(s) db.",
            )
        }


@pytest.mark.usefixtures("provider")
class TestIAM:
    def test_service_account_admin(self):
        result = statuses("iam_service_account_no_administrative_privileges")
        # elsewhere lives in a project of the tenant and is found through its group membership
        assert result == {"ci": "FAIL", "elsewhere": "FAIL", "reader": "PASS"}

    def test_service_account_outside_scope_keeps_its_region(self, api):
        from conftest import PROJECT, reset_service_clients
        from prowler_nebius.nebius_provider import NebiusProvider

        reset_service_clients()
        NebiusProvider(
            api=api,
            project_ids=[PROJECT],
            config_content={"x": 1},
            mutelist_content={"Accounts": {}},
        )
        module = importlib.import_module(
            "prowler_nebius.services.iam.iam_service_account_no_administrative_privileges."
            "iam_service_account_no_administrative_privileges"
        )
        findings = module.iam_service_account_no_administrative_privileges().execute()
        regions = {f.resource_name: f.region for f in findings}
        assert regions["elsewhere"] == "us-central1"
        reset_service_clients()

    def test_key_rotation(self):
        result = statuses("iam_service_account_key_rotated_90_days")
        assert result == {
            "ci/accesskey-old": "FAIL",
            "ci/accesskey-new": "PASS",
        }  # inactive key skipped

    def test_key_expiration(self):
        result = statuses("iam_service_account_key_expiration_set")
        assert result == {"ci/accesskey-old": "FAIL", "ci/accesskey-new": "PASS"}

    def test_tenant_admin_count(self):
        result = run("iam_tenant_admin_count")
        status, text = result["acme"]
        assert status == "FAIL"  # Bob is blocked, so only Alice counts
        assert "1 active administrators (alice@example.com)" in text


@pytest.mark.usefixtures("provider")
class TestStorage:
    def test_public_access(self):
        assert statuses("storage_bucket_public_access") == {
            "public": "FAIL",
            "private": "PASS",
            "policy": "FAIL",
        }

    def test_versioning(self):
        assert statuses("storage_bucket_versioning_enabled") == {
            "public": "FAIL",
            "private": "PASS",
            "policy": "FAIL",
        }

    def test_lifecycle(self):
        assert statuses("storage_bucket_lifecycle_management_enabled") == {
            "public": "FAIL",
            "private": "PASS",
            "policy": "FAIL",
        }

    def test_object_audit_logging(self):
        assert statuses("storage_bucket_object_audit_logging_enabled") == {
            "public": "FAIL",
            "private": "PASS",
            "policy": "FAIL",
        }

    def test_insecure_endpoint(self):
        assert statuses("storage_bucket_insecure_endpoint_disabled") == {
            "public": "FAIL",
            "private": "PASS",
            "policy": "PASS",
        }


@pytest.mark.usefixtures("provider")
class TestKMSAndMK8S:
    def test_kms_rotation(self):
        assert statuses("kms_key_rotation_enabled") == {
            "rotated": "PASS",
            "static": "FAIL",
            "slow": "FAIL",
        }

    def test_mk8s_public_endpoint(self):
        assert statuses("mk8s_cluster_public_endpoint_restricted") == {
            "open": "FAIL",
            "limited": "PASS",
            "private": "PASS",
        }

    def test_mk8s_audit_logs(self):
        assert statuses("mk8s_cluster_audit_logs_enabled") == {
            "open": "FAIL",
            "limited": "PASS",
            "private": "FAIL",
        }


def test_failed_api_call_does_not_stop_the_scan(api):
    from conftest import reset_service_clients

    from prowler_nebius.nebius_provider import NebiusProvider

    api.failing.add("buckets")
    reset_service_clients()
    NebiusProvider(api=api, config_content={"x": 1}, mutelist_content={"Accounts": {}})
    assert statuses("storage_bucket_public_access") == {}
    assert statuses("compute_instance_public_ip")["web"] == "FAIL"
    reset_service_clients()
