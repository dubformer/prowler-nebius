from pydantic.v1 import BaseModel

from prowler_nebius.lib.service import NebiusService, meta, spec


def duration_seconds(value) -> int:
    """Parse a protobuf JSON duration ("7776000s") or a number of seconds."""
    if value in (None, ""):
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    try:
        return int(float(text[:-1] if text.endswith("s") else text))
    except ValueError:
        return 0


class SymmetricKey(BaseModel):
    id: str
    name: str
    project_id: str
    region: str
    rotation_period_seconds: int = 0


class KMS(NebiusService):
    def __init__(self, provider):
        super().__init__("kms", provider)
        self.keys: list[SymmetricKey] = []
        for project_id in self.projects:
            for item in self._list("symmetric_keys", parent_id=project_id):
                self.keys.append(
                    SymmetricKey(
                        id=meta(item).get("id", ""),
                        name=meta(item).get("name", ""),
                        project_id=project_id,
                        region=self._region(project_id),
                        rotation_period_seconds=duration_seconds(
                            spec(item).get("rotation_period")
                        ),
                    )
                )
