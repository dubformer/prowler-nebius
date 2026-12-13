import os
from argparse import Namespace
from html import escape
from typing import Any, Optional

from prowler.config.config import (
    default_config_file_path,
    get_default_mute_file_path,
    load_and_validate_config_file,
)
from prowler.lib.logger import logger
from prowler.lib.utils.utils import print_boxes
from prowler.providers.common.models import Connection
from prowler.providers.common.provider import Provider

from prowler_nebius import __version__
from prowler_nebius.exceptions import (
    NebiusNoProjectsError,
    NebiusSetUpSessionError,
    NebiusTenantError,
)
from prowler_nebius.lib.api import NebiusAPI
from prowler_nebius.lib.mutelist import NebiusMutelist
from prowler_nebius.models import (
    NebiusIdentityInfo,
    NebiusOutputOptions,
    NebiusProject,
)

TOKEN_ENV = "NEBIUS_IAM_TOKEN"


class NebiusProvider(Provider):
    """Prowler provider for Nebius AI Cloud, loaded as an external plug-in through entry points.

    One scan covers one tenant: tenant-level IAM (groups, members, access permits, users) and the resources of the
    projects in scope (all active projects of the tenant unless ``--project-id`` narrows them).
    """

    _type: str = "nebius"
    _cli_help_text = "Nebius AI Cloud Provider (plug-in)"
    sdk_only = True

    def __init__(
        self,
        tenant_id: Optional[str] = None,
        project_ids: Optional[list[str]] = None,
        credentials_file: Optional[str] = None,
        profile: Optional[str] = None,
        config_path: Optional[str] = None,
        config_content: Optional[dict] = None,
        fixer_config: Optional[dict] = None,
        mutelist_path: Optional[str] = None,
        mutelist_content: Optional[dict] = None,
        api: Any = None,
    ):
        logger.info("Initializing Nebius Provider...")
        self._credentials_file = credentials_file or os.getenv(
            "NEBIUS_CREDENTIALS_FILE"
        )
        self._profile = profile or os.getenv("NEBIUS_PROFILE")
        self._fixer_config = fixer_config or {}

        if config_content:
            self._audit_config = config_content
        else:
            self._audit_config = load_and_validate_config_file(
                self._type, config_path or default_config_file_path
            )

        if mutelist_content:
            self._mutelist = NebiusMutelist(mutelist_content=mutelist_content)
        else:
            self._mutelist = NebiusMutelist(
                mutelist_path=mutelist_path or get_default_mute_file_path(self._type)
            )

        # `api` lets tests inject a fake with the NebiusAPI interface.
        if api is not None:
            self._session = api
            self._auth_method = "injected"
        else:
            self._session, self._auth_method = self.setup_session(
                self._credentials_file, self._profile
            )

        self._identity = self._build_identity(
            tenant_id or os.getenv("NEBIUS_TENANT_ID"), project_ids
        )
        Provider.set_global_provider(self)

    # --- Session and identity -------------------------------------------------------------------------------

    @staticmethod
    def setup_session(
        credentials_file: Optional[str] = None, profile: Optional[str] = None
    ) -> tuple[NebiusAPI, str]:
        """Create the SDK. Order: service account credentials file, NEBIUS_IAM_TOKEN, Nebius CLI profile."""
        try:
            from nebius.sdk import SDK

            user_agent = f"prowler-nebius/{__version__}"
            if credentials_file:
                sdk = SDK(
                    credentials_file_name=credentials_file,
                    user_agent_prefix=user_agent,
                )
                method = "service_account_credentials_file"
            elif os.getenv(TOKEN_ENV) and not profile:
                sdk = SDK(user_agent_prefix=user_agent)
                method = "iam_token_env"
            else:
                from nebius.aio.cli_config import Config

                sdk = SDK(
                    config_reader=Config(profile=profile),
                    user_agent_prefix=user_agent,
                )
                method = f"cli_profile:{profile or 'default'}"
            return NebiusAPI(sdk), method
        except Exception as error:
            raise NebiusSetUpSessionError(
                f"Could not create the Nebius SDK session: {error}"
            ) from error

    def _whoami(self) -> tuple[str, str]:
        try:
            profile = self._session.whoami()
        except Exception as error:
            raise NebiusSetUpSessionError(
                f"Could not authenticate to Nebius (iam whoami): {error}"
            ) from error
        if profile.get("user_profile"):
            user = profile["user_profile"]
            email = (user.get("attributes") or {}).get("email") or user.get("id", "")
            return email, "user"
        account = profile.get("service_account_profile") or {}
        info = account.get("info", {}) or {}
        return (info.get("metadata", {}) or {}).get("id", ""), "service_account"

    def _build_identity(
        self, tenant_id: Optional[str], project_ids: Optional[list[str]]
    ) -> NebiusIdentityInfo:
        principal, principal_type = self._whoami()

        tenants = self._session.list("tenants")
        by_id = {t["metadata"]["id"]: t for t in tenants}
        if tenant_id:
            if tenant_id not in by_id:
                raise NebiusTenantError(
                    f"Tenant {tenant_id} is not visible to {principal}. "
                    f"Visible tenants: {', '.join(sorted(by_id)) or 'none'}"
                )
            tenant = by_id[tenant_id]
        else:
            active = [
                t
                for t in tenants
                if (t.get("status") or {}).get("suspension_state") != "SUSPENDED"
            ]
            if len(active) != 1:
                names = ", ".join(
                    f"{t['metadata']['id']} ({t['metadata'].get('name', '')})"
                    for t in active
                )
                raise NebiusTenantError(
                    "Pass --tenant-id (or NEBIUS_TENANT_ID): "
                    + (
                        f"several active tenants: {names}"
                        if active
                        else "no active tenant found"
                    )
                )
            tenant = active[0]
        tenant_id = tenant["metadata"]["id"]

        projects = {}
        for item in self._session.list("projects", parent_id=tenant_id):
            if (item.get("status") or {}).get("suspension_state") == "SUSPENDED":
                continue
            project = NebiusProject(
                id=item["metadata"]["id"],
                name=item["metadata"].get("name", ""),
                region=(item.get("status") or {}).get("region")
                or (item.get("spec") or {}).get("region", ""),
            )
            projects[project.id] = project
        all_projects = dict(projects)
        if project_ids:
            missing = sorted(set(project_ids) - set(projects))
            if missing:
                logger.warning(
                    f"Projects not found in tenant {tenant_id}: {', '.join(missing)}"
                )
            projects = {p: projects[p] for p in project_ids if p in projects}
            if not projects:
                raise NebiusNoProjectsError(
                    f"None of the projects {', '.join(project_ids)} exists in tenant {tenant_id}"
                )

        return NebiusIdentityInfo(
            tenant_id=tenant_id,
            tenant_name=tenant["metadata"].get("name", ""),
            principal=principal,
            principal_type=principal_type,
            auth_method=self._auth_method,
            projects=projects,
            all_projects=all_projects,
        )

    # --- Provider interface ---------------------------------------------------------------------------------

    @property
    def type(self) -> str:
        return self._type

    @property
    def identity(self) -> NebiusIdentityInfo:
        return self._identity

    @property
    def session(self) -> NebiusAPI:
        return self._session

    @property
    def audit_config(self) -> dict:
        return self._audit_config

    @property
    def fixer_config(self) -> dict:
        return self._fixer_config

    @property
    def mutelist(self) -> NebiusMutelist:
        return self._mutelist

    @property
    def auth_method(self) -> str:
        return self._auth_method

    def print_credentials(self) -> None:
        projects = ", ".join(
            f"{p.name or p.id} ({p.region})" for p in self._identity.projects.values()
        )
        report_lines = [
            f"Nebius tenant: {self._identity.tenant_name} ({self._identity.tenant_id})",
            f"Principal: {self._identity.principal} ({self._identity.principal_type})",
            f"Authentication: {self._auth_method}",
            f"Projects: {projects or 'none'}",
        ]
        print_boxes(report_lines, "Using the Nebius credentials below:")

    @staticmethod
    def test_connection(
        credentials_file: Optional[str] = None,
        profile: Optional[str] = None,
        raise_on_exception: bool = True,
    ) -> Connection:
        try:
            api, _ = NebiusProvider.setup_session(credentials_file, profile)
            api.whoami()
            return Connection(is_connected=True)
        except Exception as error:
            if raise_on_exception:
                raise
            return Connection(is_connected=False, error=error)

    # --- Dynamic provider contract (Prowler >= 5.x plug-ins) ------------------------------------------------

    @classmethod
    def init_parser(cls, parser_instance) -> None:
        parser = parser_instance.subparsers.add_parser(
            "nebius",
            parents=[parser_instance.common_providers_parser],
            help=cls._cli_help_text,
        )
        scope = parser.add_argument_group("Scope")
        scope.add_argument(
            "--tenant-id",
            default=None,
            help="Tenant to audit (or NEBIUS_TENANT_ID). Required when several active tenants are visible.",
        )
        scope.add_argument(
            "--project-id",
            "--project-ids",
            nargs="+",
            default=None,
            dest="nebius_project_ids",
            help="Projects to audit (default: all active projects of the tenant)",
        )
        auth = parser.add_argument_group("Authentication")
        auth.add_argument(
            "--credentials-file",
            default=None,
            dest="nebius_credentials_file",
            help="Service account credentials JSON (or NEBIUS_CREDENTIALS_FILE). "
            f"Without it, {TOKEN_ENV} is used if set, else the Nebius CLI profile.",
        )
        auth.add_argument(
            "--profile",
            default=None,
            dest="nebius_profile",
            help="Nebius CLI profile to read from ~/.nebius/config.yaml (or NEBIUS_PROFILE)",
        )

    @classmethod
    def from_cli_args(
        cls, arguments: Namespace, fixer_config: dict
    ) -> "NebiusProvider":
        return cls(
            tenant_id=getattr(arguments, "tenant_id", None),
            project_ids=getattr(arguments, "nebius_project_ids", None),
            credentials_file=getattr(arguments, "nebius_credentials_file", None),
            profile=getattr(arguments, "nebius_profile", None),
            config_path=getattr(arguments, "config_file", None),
            fixer_config=fixer_config,
            mutelist_path=getattr(arguments, "mutelist_file", None),
        )

    def get_output_options(self, arguments, bulk_checks_metadata):
        return NebiusOutputOptions(arguments, bulk_checks_metadata, self._identity)

    def get_stdout_detail(self, finding) -> str:
        return finding.region

    def get_finding_sort_key(self) -> Optional[str]:
        return "region"

    def get_summary_entity(self) -> tuple:
        return (
            "Tenant",
            self._identity.tenant_name or self._identity.tenant_id,
        )

    def get_mutelist_finding_args(self) -> dict:
        return {"tenant_id": self._identity.tenant_id}

    def get_finding_output_data(self, check_output) -> dict:
        return {
            "auth_method": self._auth_method,
            "account_uid": self._identity.tenant_id,
            "account_name": self._identity.tenant_name,
            "account_email": self._identity.principal
            if self._identity.principal_type == "user"
            else "",
            "resource_name": check_output.resource_name,
            "resource_uid": check_output.resource_id,
            "region": check_output.region,
        }

    def get_html_assessment_summary(self) -> str:
        identity = self._identity
        projects = "".join(
            f"<li class='list-group-item'><b>Project:</b> {escape(p.name or p.id)} "
            f"({escape(p.id)}, {escape(p.region)})</li>"
            for p in identity.projects.values()
        )
        return f"""
                <div class="col-md-2">
                    <div class="card">
                        <div class="card-header">Nebius Assessment Summary</div>
                        <ul class="list-group list-group-flush">
                            <li class="list-group-item"><b>Tenant:</b> {escape(identity.tenant_name)}</li>
                            <li class="list-group-item"><b>Tenant ID:</b> {escape(identity.tenant_id)}</li>
                            {projects}
                        </ul>
                    </div>
                </div>
                <div class="col-md-4">
                    <div class="card">
                        <div class="card-header">Nebius Credentials</div>
                        <ul class="list-group list-group-flush">
                            <li class="list-group-item"><b>Principal:</b> {escape(identity.principal)}</li>
                            <li class="list-group-item"><b>Authentication:</b> {escape(self._auth_method)}</li>
                        </ul>
                    </div>
                </div>"""
