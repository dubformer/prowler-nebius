"""A stand-in for NebiusAPI that serves dicts in the CLI/SDK JSON shape, keyed by call name and parent ID."""

from collections import defaultdict


class FakeAPI:
    def __init__(self, whoami: dict | None = None):
        self._whoami = whoami or {
            "user_profile": {
                "id": "useraccount-test",
                "attributes": {"email": "auditor@example.com"},
            }
        }
        self._data: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.calls: list[tuple[str, dict]] = []
        self.failing: set[str] = set()

    def add(self, name: str, parent_id: str, *items: dict) -> "FakeAPI":
        self._data[(name, parent_id)].extend(items)
        return self

    def list(self, name: str, **fields) -> list[dict]:
        self.calls.append((name, fields))
        if name in self.failing:
            raise RuntimeError(f"{name} unavailable")
        return list(self._data.get((name, fields.get("parent_id", "")), []))

    def whoami(self) -> dict:
        return self._whoami

    def close(self) -> None:
        pass
