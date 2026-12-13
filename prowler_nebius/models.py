from prowler.config.config import output_file_timestamp
from prowler.providers.common.models import ProviderOutputOptions
from pydantic.v1 import BaseModel


class NebiusProject(BaseModel):
    id: str
    name: str = ""
    region: str = ""


class NebiusIdentityInfo(BaseModel):
    """Who runs the scan and what it covers: one tenant and the projects in scope."""

    tenant_id: str
    tenant_name: str = ""
    principal: str = ""  # e-mail of the user, or the service account ID
    principal_type: str = ""  # "user" or "service_account"
    auth_method: str = ""
    projects: dict[str, NebiusProject] = {}  # in scope
    all_projects: dict[
        str, NebiusProject
    ] = {}  # every active project of the tenant, to place resources by region

    @property
    def account_id(self) -> str:
        return self.tenant_id


class NebiusOutputOptions(ProviderOutputOptions):
    def __init__(self, arguments, bulk_checks_metadata, identity: NebiusIdentityInfo):
        super().__init__(arguments, bulk_checks_metadata)
        if getattr(arguments, "output_filename", None):
            self.output_filename = arguments.output_filename
        else:
            self.output_filename = (
                f"prowler-output-nebius-{identity.tenant_id}-{output_file_timestamp}"
            )
