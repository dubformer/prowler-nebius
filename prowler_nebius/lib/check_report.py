from dataclasses import dataclass
from typing import Any, Dict

from prowler.lib.check.models import Check_Report


@dataclass
class CheckReportNebius(Check_Report):
    """A Nebius finding. ``resource`` is one of the service models (or a dict) with id, name, project_id, region."""

    resource_id: str
    resource_name: str
    project_id: str
    region: str

    def __init__(self, metadata: Dict, resource: Any) -> None:
        super().__init__(metadata, resource)

        def get(attribute: str, default: str = "") -> str:
            if isinstance(resource, dict):
                return resource.get(attribute, default) or default
            return getattr(resource, attribute, default) or default

        self.resource_id = get("id")
        self.resource_name = get("name") or self.resource_id
        self.project_id = get("project_id")
        self.region = get("region", "global")
