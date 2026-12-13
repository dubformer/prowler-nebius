from typing import Any

from prowler.lib.logger import logger


def meta(item: dict) -> dict:
    return item.get("metadata", {}) or {}


def spec(item: dict) -> dict:
    return item.get("spec", {}) or {}


def status(item: dict) -> dict:
    return item.get("status", {}) or {}


class NebiusService:
    """Base class of Nebius services: holds the API, the tenant and the projects in scope.

    Subclasses load their resources in ``__init__``. ``_list`` never raises: a failed call is logged and returns
    an empty list, so one unavailable API does not stop the scan.
    """

    def __init__(self, service: str, provider: Any):
        self.service = service
        self.provider = provider
        self.api = provider.session
        self.audit_config = provider.audit_config or {}
        self.fixer_config = getattr(provider, "fixer_config", {}) or {}
        self.tenant_id = provider.identity.tenant_id
        self.projects = provider.identity.projects

    def _list(self, name: str, **fields: Any) -> list[dict]:
        try:
            return self.api.list(name, **fields)
        except Exception as error:
            logger.error(
                f"{self.service} -- list {name} {fields}: "
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return []

    def _region(self, project_id: str) -> str:
        project = self.projects.get(project_id) or getattr(
            self.provider.identity, "all_projects", {}
        ).get(project_id)
        return project.region if project else ""
