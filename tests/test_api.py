"""NebiusAPI against real SDK message classes, with the gRPC client replaced by a stub."""

from nebius.api.nebius.common.v1 import ResourceMetadata
from nebius.api.nebius.compute.v1 import (
    Instance,
    InstanceSpec,
    ListInstancesResponse,
    NetworkInterfaceSpec,
)
from nebius.api.nebius.iam.v1 import (
    GroupMembership,
    GroupMembershipSpec,
    ListGroupMembershipsResponse,
)

from prowler_nebius.lib.api import NebiusAPI


class Done:
    def __init__(self, value):
        self.value = value

    def wait(self):
        return self.value


class PagedClient:
    def __init__(self, pages):
        self.pages = pages
        self.requests = []

    def list(self, request, **kwargs):
        self.requests.append(request)
        self.kwargs = kwargs
        return Done(self.pages[len(self.requests) - 1])

    list_members = list


def instance(name):
    return Instance(
        metadata=ResourceMetadata(
            id=f"computeinstance-{name}", name=name, parent_id="project-x"
        ),
        spec=InstanceSpec(
            network_interfaces=[NetworkInterfaceSpec(subnet_id="vpcsubnet-x")]
        ),
    )


def test_list_follows_pages_and_returns_cli_shaped_dicts():
    client = PagedClient(
        [
            ListInstancesResponse(
                items=[instance("a"), instance("b")], next_page_token="t2"
            ),
            ListInstancesResponse(items=[instance("c")]),
        ]
    )
    api = NebiusAPI(sdk=None, page_size=2)
    api._clients["compute.v1.InstanceServiceClient"] = client
    items = api.list("instances", parent_id="project-x")
    assert [i["metadata"]["name"] for i in items] == ["a", "b", "c"]
    assert items[0]["metadata"]["parent_id"] == "project-x"  # snake_case, as in the CLI
    assert items[0]["spec"]["network_interfaces"] == [{"subnet_id": "vpcsubnet-x"}]
    assert [r.page_token for r in client.requests] == ["", "t2"]
    assert all(r.parent_id == "project-x" and r.page_size == 2 for r in client.requests)
    assert client.kwargs == {"timeout": 60.0, "auth_timeout": 60.0}


def test_memberships_field():
    client = PagedClient(
        [
            ListGroupMembershipsResponse(
                memberships=[
                    GroupMembership(
                        spec=GroupMembershipSpec(member_id="serviceaccount-x")
                    )
                ]
            )
        ]
    )
    api = NebiusAPI(sdk=None)
    api._clients["iam.v1.GroupMembershipServiceClient"] = client
    assert api.list("group_members", parent_id="group-x") == [
        {"spec": {"member_id": "serviceaccount-x"}}
    ]


def test_every_call_maps_to_sdk_classes():
    import importlib

    from prowler_nebius.lib.api import LIST_CALLS

    for name, (api, client, method, request) in LIST_CALLS.items():
        module = importlib.import_module(f"nebius.api.nebius.{api}")
        assert hasattr(getattr(module, client), method), name
        fields = getattr(module, request)()
        assert hasattr(fields, "page_token") and hasattr(fields, "page_size"), name
