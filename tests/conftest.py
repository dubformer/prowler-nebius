import sys

import pytest
from fake_api import FakeAPI

TENANT = "tenant-e00test"
PROJECT = "project-e00main"
OTHER_PROJECT = "project-e00other"
REGION = "eu-north1"


def res(id_, name="", parent=PROJECT, created="2026-12-01T00:00:00Z", **parts):
    return {
        "metadata": {
            "id": id_,
            "name": name,
            "parent_id": parent,
            "created_at": created,
        },
        **parts,
    }


def instance(
    id_,
    name,
    *,
    public_ip=None,
    groups=("vpcsecuritygroup-app",),
    interfaces=1,
    user_data="",
):
    nics = [
        {
            "subnet_id": "vpcsubnet-main",
            "security_groups": [{"id": g} for g in groups],
        }
        for _ in range(interfaces)
    ]
    status_nics = [
        {"public_ip_address": {"address": public_ip}} if public_ip else {}
        for _ in range(interfaces)
    ]
    return res(
        id_,
        name,
        spec={"network_interfaces": nics, "cloud_init_user_data": user_data},
        status={"state": "RUNNING", "network_interfaces": status_nics},
    )


def rule(
    id_,
    name,
    *,
    source_cidrs=None,
    ports=None,
    protocol="TCP",
    access="ALLOW",
    source_group=None,
    egress=False,
):
    if egress:
        return res(
            id_,
            name,
            spec={"access": access, "protocol": protocol, "egress": {}},
            status={"direction": "EGRESS"},
        )
    ingress = {}
    if source_cidrs is not None:
        ingress["source_cidrs"] = source_cidrs
    if ports:
        ingress["destination_ports"] = ports
    if source_group:
        ingress["source_security_group_id"] = source_group
    return res(
        id_,
        name,
        spec={"access": access, "protocol": protocol, "ingress": ingress},
        status={"direction": "INGRESS"},
    )


def build_api() -> FakeAPI:
    """One tenant with two projects and resources that pass and fail every check."""
    api = FakeAPI()
    api.add(
        "tenants",
        "",
        res(TENANT, "acme", parent="root", status={"suspension_state": "NONE"}),
        res(
            "tenant-e00old",
            "old",
            parent="root",
            status={"suspension_state": "SUSPENDED"},
        ),
    )
    api.add(
        "projects",
        TENANT,
        res(
            PROJECT,
            "main",
            parent=TENANT,
            spec={"region": REGION},
            status={"region": REGION},
        ),
        res(OTHER_PROJECT, "other", parent=TENANT, status={"region": "us-central1"}),
    )

    # Compute
    api.add(
        "instances",
        PROJECT,
        instance("computeinstance-web", "web", public_ip="203.0.113.10/32"),
        instance(
            "computeinstance-db",
            "db",
            groups=(),
            user_data="#cloud-config\npassword: hunter2\n",
        ),
        instance("computeinstance-router", "router", interfaces=2),
    )
    api.add(
        "disks",
        PROJECT,
        res(
            "computedisk-ssd",
            "web-boot",
            spec={"type": "NETWORK_SSD", "forbid_deletion": True},
            status={"read_write_attachment": "computeinstance-web"},
        ),
        res(
            "computedisk-nrd",
            "scratch",
            spec={"type": "NETWORK_SSD_NON_REPLICATED", "disk_encryption": {}},
            status={},
        ),
        res(
            "computedisk-nrd-enc",
            "scratch-enc",
            spec={
                "type": "NETWORK_SSD_NON_REPLICATED",
                "disk_encryption": {"type": "DISK_ENCRYPTION_MANAGED"},
            },
            status={"read_only_attachments": ["computeinstance-db"]},
        ),
    )
    api.add(
        "filesystems",
        PROJECT,
        res(
            "computefilesystem-shared",
            "shared",
            spec={"type": "NETWORK_HDD"},
            status={"read_write_attachments": ["computeinstance-web"]},
        ),
    )

    # VPC: app group open to the world on 443 and 22, admin group open on all ports, default group allow-all
    api.add(
        "security_groups",
        PROJECT,
        res(
            "vpcsecuritygroup-app",
            "app",
            spec={"network_id": "vpcnetwork-main"},
            status={"default": False},
        ),
        res(
            "vpcsecuritygroup-default",
            "default-sg",
            spec={"network_id": "vpcnetwork-main"},
            status={"default": True},
        ),
        res(
            "vpcsecuritygroup-unused",
            "unused",
            spec={"network_id": "vpcnetwork-main"},
            status={"default": False},
        ),
    )
    api.add(
        "security_rules",
        "vpcsecuritygroup-app",
        rule("r1", "https", source_cidrs=["0.0.0.0/0"], ports=[443]),
        rule("r2", "ssh", source_cidrs=["0.0.0.0/0"], ports=[22]),
        rule("r3", "internal", protocol="ANY", source_group="vpcsecuritygroup-app"),
        rule("r4", "office-rdp", source_cidrs=["198.51.100.7/32"], ports=[3389]),
        rule("r5", "egress", protocol="ANY", egress=True),
    )
    api.add(
        "security_rules",
        "vpcsecuritygroup-default",
        rule("d1", "default-in", protocol="ANY"),
    )
    api.add(
        "security_rules",
        "vpcsecuritygroup-unused",
        rule("u1", "rdp", source_cidrs=["0.0.0.0/0"], ports=[3389]),
    )

    # IAM
    api.add(
        "tenant_users",
        TENANT,
        {
            "tenant_user_account": res(
                "tenantuseraccount-alice", parent=TENANT, status={"state": "ACTIVE"}
            ),
            "attributes": {"email": "alice@example.com", "name": "Alice"},
        },
        {
            "tenant_user_account": res(
                "tenantuseraccount-bob", parent=TENANT, status={"state": "BLOCKED"}
            ),
            "attributes": {"email": "bob@example.com", "name": "Bob"},
        },
    )
    api.add(
        "service_accounts",
        PROJECT,
        res("serviceaccount-ci", "ci", status={"active": True}),
        res("serviceaccount-reader", "reader", status={"active": True}),
    )
    api.add(
        "groups",
        TENANT,
        res("group-admins", "admins", parent=TENANT),
        res("group-editors", "editors", parent=TENANT),
        res("group-viewers", "viewers", parent=TENANT),
    )
    api.add(
        "access_permits",
        "group-admins",
        {"spec": {"resource_id": TENANT, "role": "admin"}},
    )
    api.add(
        "access_permits",
        "group-editors",
        {"spec": {"resource_id": TENANT, "role": "editor"}},
    )
    api.add(
        "access_permits",
        "group-viewers",
        {"spec": {"resource_id": TENANT, "role": "viewer"}},
    )
    api.add(
        "group_members",
        "group-admins",
        {
            "spec": {"member_id": "tenantuseraccount-alice"},
            "status": {"tenant_user_account_status": {"state": "ACTIVE"}},
        },
        {
            "spec": {"member_id": "tenantuseraccount-bob"},
            "status": {"tenant_user_account_status": {"state": "BLOCKED"}},
        },
    )
    api.add(
        "group_members",
        "group-editors",
        {
            "spec": {"member_id": "serviceaccount-ci"},
            "status": {
                "service_account_status": {"active": True},
                "group_member_metadata": {
                    "id": "serviceaccount-ci",
                    "name": "ci",
                    "parent_id": PROJECT,
                },
            },
        },
        {
            "spec": {"member_id": "serviceaccount-elsewhere"},
            "status": {
                "service_account_status": {"active": True},
                "group_member_metadata": {
                    "id": "serviceaccount-elsewhere",
                    "name": "elsewhere",
                    "parent_id": OTHER_PROJECT,
                },
            },
        },
    )
    api.add(
        "group_members",
        "group-viewers",
        {
            "spec": {"member_id": "serviceaccount-reader"},
            "status": {
                "group_member_metadata": {
                    "id": "serviceaccount-reader",
                    "name": "reader",
                    "parent_id": PROJECT,
                }
            },
        },
    )
    api.add(
        "access_keys",
        PROJECT,
        res(
            "accesskey-old",
            parent=PROJECT,
            created="2024-01-01T00:00:00Z",
            spec={
                "account": {"service_account": {"id": "serviceaccount-ci"}},
                "expires_at": "1970-01-01T00:00:00Z",
            },
            status={"state": "ACTIVE"},
        ),
        res(
            "accesskey-new",
            parent=PROJECT,
            created="2026-12-01T00:00:00Z",
            spec={
                "account": {"service_account": {"id": "serviceaccount-ci"}},
                "expires_at": "2027-03-01T00:00:00Z",
            },
            status={"state": "ACTIVE"},
        ),
        res(
            "accesskey-off",
            parent=PROJECT,
            created="2023-01-01T00:00:00Z",
            spec={"account": {"service_account": {"id": "serviceaccount-ci"}}},
            status={"state": "INACTIVE"},
        ),
    )

    # Object Storage
    api.add(
        "buckets",
        PROJECT,
        res(
            "storagebucket-public",
            "public",
            spec={"versioning_policy": "DISABLED"},
            status={
                "anonymous_access_enabled": True,
                "region": REGION,
                "insecure_endpoint": {"mode": "ALL"},
            },
        ),
        res(
            "storagebucket-private",
            "private",
            spec={
                "versioning_policy": "ENABLED",
                "object_audit_logging": "MUTATE_ONLY",
                "lifecycle_configuration": {"rules": [{"id": "expire"}]},
            },
            status={"region": REGION, "insecure_endpoint": {"mode": "DISABLED"}},
        ),
        res(
            "storagebucket-policy",
            "policy",
            spec={"bucket_policy": {"rules": [{"anonymous": {}, "paths": ["*"]}]}},
            status={"region": REGION},
        ),
    )

    # KMS and Managed Kubernetes
    api.add(
        "symmetric_keys",
        PROJECT,
        res("kmskey-rotated", "rotated", spec={"rotation_period": "7776000s"}),
        res("kmskey-static", "static", spec={}),
        res("kmskey-slow", "slow", spec={"rotation_period": "63072000s"}),
    )
    api.add(
        "mk8s_clusters",
        PROJECT,
        res(
            "mk8scluster-open",
            "open",
            spec={"control_plane": {"endpoints": {"public_endpoint": {}}}},
        ),
        res(
            "mk8scluster-limited",
            "limited",
            spec={
                "control_plane": {
                    "endpoints": {
                        "public_endpoint": {"allowed_cidrs": ["198.51.100.0/24"]}
                    },
                    "audit_logs": {},
                }
            },
        ),
        res(
            "mk8scluster-private", "private", spec={"control_plane": {"endpoints": {}}}
        ),
    )
    return api


def reset_service_clients():
    """Service clients are module-level singletons: drop them so the next import scans the current provider."""
    for name in list(sys.modules):
        if name.startswith("prowler_nebius.services."):
            del sys.modules[name]


@pytest.fixture
def api():
    return build_api()


@pytest.fixture
def provider(api):
    from prowler_nebius.nebius_provider import NebiusProvider

    reset_service_clients()
    provider = NebiusProvider(
        api=api,
        config_content={"secrets_validate": False},
        mutelist_content={"Accounts": {}},
    )
    yield provider
    reset_service_clients()
