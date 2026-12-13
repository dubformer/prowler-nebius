from pydantic.v1 import BaseModel

from prowler_nebius.lib.service import NebiusService, meta, spec


class Cluster(BaseModel):
    id: str
    name: str
    project_id: str
    region: str
    public_endpoint: bool = False
    public_endpoint_allowed_cidrs: list[str] = []
    audit_logs: bool = False


class MK8S(NebiusService):
    def __init__(self, provider):
        super().__init__("mk8s", provider)
        self.clusters: list[Cluster] = []
        for project_id in self.projects:
            for item in self._list("mk8s_clusters", parent_id=project_id):
                control_plane = spec(item).get("control_plane", {}) or {}
                endpoints = control_plane.get("endpoints", {}) or {}
                public = endpoints.get("public_endpoint")
                self.clusters.append(
                    Cluster(
                        id=meta(item).get("id", ""),
                        name=meta(item).get("name", ""),
                        project_id=project_id,
                        region=self._region(project_id),
                        public_endpoint=public is not None,
                        public_endpoint_allowed_cidrs=(public or {}).get(
                            "allowed_cidrs", []
                        )
                        or [],
                        audit_logs=control_plane.get("audit_logs") is not None,
                    )
                )
