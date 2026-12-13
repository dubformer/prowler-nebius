"""Read-only access to the Nebius API through the official Python SDK.

Every call the provider makes goes through :class:`NebiusAPI`, which returns plain dicts in the same shape as
``nebius ... --format json`` (snake_case field names). Services parse those dicts, so tests can feed them recorded
or synthetic JSON through a fake with the same ``list``/``get`` interface, without the SDK or network access.
"""

import importlib
from typing import Any

from prowler.lib.logger import logger

# name -> (api module under nebius.api.nebius, client class, method, request class)
LIST_CALLS: dict[str, tuple[str, str, str, str]] = {
    # IAM
    "tenants": ("iam.v1", "TenantServiceClient", "list", "ListTenantsRequest"),
    "projects": ("iam.v1", "ProjectServiceClient", "list", "ListProjectsRequest"),
    "groups": ("iam.v1", "GroupServiceClient", "list", "ListGroupsRequest"),
    "group_members": (
        "iam.v1",
        "GroupMembershipServiceClient",
        "list_members",
        "ListGroupMembershipsRequest",
    ),
    "access_permits": (
        "iam.v1",
        "AccessPermitServiceClient",
        "list",
        "ListAccessPermitRequest",
    ),
    "tenant_users": (
        "iam.v1",
        "TenantUserAccountWithAttributesServiceClient",
        "list",
        "ListTenantUserAccountsWithAttributesRequest",
    ),
    "service_accounts": (
        "iam.v1",
        "ServiceAccountServiceClient",
        "list",
        "ListServiceAccountRequest",
    ),
    "access_keys": (
        "iam.v1",
        "AccessKeyServiceClient",
        "list",
        "ListAccessKeysRequest",
    ),
    "auth_public_keys": (
        "iam.v1",
        "AuthPublicKeyServiceClient",
        "list",
        "ListAuthPublicKeyRequest",
    ),
    "static_keys": (
        "iam.v1",
        "StaticKeyServiceClient",
        "list",
        "ListStaticKeysRequest",
    ),
    # Compute
    "instances": (
        "compute.v1",
        "InstanceServiceClient",
        "list",
        "ListInstancesRequest",
    ),
    "disks": ("compute.v1", "DiskServiceClient", "list", "ListDisksRequest"),
    "filesystems": (
        "compute.v1",
        "FilesystemServiceClient",
        "list",
        "ListFilesystemsRequest",
    ),
    # VPC
    "networks": ("vpc.v1", "NetworkServiceClient", "list", "ListNetworksRequest"),
    "security_groups": (
        "vpc.v1",
        "SecurityGroupServiceClient",
        "list",
        "ListSecurityGroupsRequest",
    ),
    "security_rules": (
        "vpc.v1",
        "SecurityRuleServiceClient",
        "list",
        "ListSecurityRulesRequest",
    ),
    # Object Storage
    "buckets": ("storage.v1", "BucketServiceClient", "list", "ListBucketsRequest"),
    # KMS
    "symmetric_keys": (
        "kms.v1",
        "SymmetricKeyServiceClient",
        "list",
        "ListSymmetricKeysRequest",
    ),
    # Managed Kubernetes
    "mk8s_clusters": ("mk8s.v1", "ClusterServiceClient", "list", "ListClustersRequest"),
}

# Response fields that hold the listed resources, in the order they are tried.
_ITEM_FIELDS = ("items", "memberships")


def message_to_dict(message: Any) -> dict:
    """Convert an SDK message to a dict with snake_case keys, like the CLI's JSON output."""
    from nebius.base.protos.json_format import message_to_dict as _to_dict

    return _to_dict(message, preserving_proto_field_name=True)


class NebiusAPI:
    """Thin wrapper over a ``nebius.sdk.SDK`` instance: list calls with pagination, results as dicts."""

    def __init__(self, sdk: Any, page_size: int = 500, timeout: float = 60.0):
        self._sdk = sdk
        self._page_size = page_size
        # Seconds per call, authorization included; without it an unreachable endpoint retries for minutes.
        self._timeout = timeout
        self._clients: dict[str, Any] = {}

    @property
    def sdk(self) -> Any:
        return self._sdk

    def _client(self, api: str, client: str) -> Any:
        key = f"{api}.{client}"
        if key not in self._clients:
            module = importlib.import_module(f"nebius.api.nebius.{api}")
            self._clients[key] = getattr(module, client)(self._sdk)
        return self._clients[key]

    def list(self, name: str, **fields: Any) -> list[dict]:
        """Return every resource of a list call, following ``next_page_token``.

        Args:
            name: a key of :data:`LIST_CALLS`, e.g. ``"instances"``.
            **fields: request fields, usually ``parent_id``.
        """
        api, client_name, method, request_name = LIST_CALLS[name]
        module = importlib.import_module(f"nebius.api.nebius.{api}")
        request_class = getattr(module, request_name)
        call = getattr(self._client(api, client_name), method)
        items: list[dict] = []
        page_token = ""
        while True:
            request = request_class(page_size=self._page_size, **fields)
            if page_token:
                request.page_token = page_token
            response = call(
                request, timeout=self._timeout, auth_timeout=self._timeout
            ).wait()
            for field in _ITEM_FIELDS:
                values = getattr(response, field, None)
                if values:
                    items.extend(message_to_dict(value) for value in values)
                    break
            page_token = getattr(response, "next_page_token", "") or ""
            if not page_token:
                return items

    def whoami(self) -> dict:
        """Return the authenticated profile (``nebius iam whoami``)."""
        module = importlib.import_module("nebius.api.nebius.iam.v1")
        client = self._client("iam.v1", "ProfileServiceClient")
        request = module.GetProfileRequest()
        return message_to_dict(
            client.get(
                request, timeout=self._timeout, auth_timeout=self._timeout
            ).wait()
        )

    def close(self) -> None:
        try:
            self._sdk.sync_close()
        except Exception as error:  # closing must never fail a scan
            logger.debug(f"Nebius SDK close: {error}")
