from pydantic.v1 import BaseModel

from prowler_nebius.lib.service import NebiusService, meta, spec, status


class Bucket(BaseModel):
    id: str
    name: str
    project_id: str
    region: str
    versioning_policy: str = ""
    lifecycle_rules: int = 0
    object_audit_logging: str = ""
    anonymous_access: bool = False
    anonymous_policy_rules: int = 0
    insecure_endpoint_mode: str = ""


class Storage(NebiusService):
    def __init__(self, provider):
        super().__init__("storage", provider)
        self.buckets: list[Bucket] = []
        for project_id in self.projects:
            for item in self._list("buckets", parent_id=project_id):
                bucket_spec, bucket_status = spec(item), status(item)
                policy_rules = (bucket_spec.get("bucket_policy") or {}).get(
                    "rules", []
                ) or []
                self.buckets.append(
                    Bucket(
                        id=meta(item).get("id", ""),
                        name=meta(item).get("name", ""),
                        project_id=project_id,
                        region=bucket_status.get("region") or self._region(project_id),
                        versioning_policy=bucket_spec.get("versioning_policy", ""),
                        lifecycle_rules=len(
                            (bucket_spec.get("lifecycle_configuration") or {}).get(
                                "rules", []
                            )
                            or []
                        ),
                        object_audit_logging=bucket_spec.get(
                            "object_audit_logging", ""
                        ),
                        anonymous_access=bool(
                            bucket_status.get("anonymous_access_enabled", False)
                        ),
                        anonymous_policy_rules=sum(
                            1 for rule in policy_rules if "anonymous" in rule
                        ),
                        insecure_endpoint_mode=(
                            bucket_status.get("insecure_endpoint") or {}
                        ).get("mode", ""),
                    )
                )
