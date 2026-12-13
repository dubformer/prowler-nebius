from datetime import datetime, timezone
from typing import Optional

from pydantic.v1 import BaseModel

from prowler_nebius.lib.service import NebiusService, meta, spec, status

# Roles that let a principal change resources or access: Nebius "admin" and "editor", and their service-scoped
# variants such as "iam.admin" or "storage.editor".
ADMIN_ROLES = ("admin", "editor")


def is_admin_role(role: str) -> bool:
    role = (role or "").lower()
    return role in ADMIN_ROLES or role.endswith(tuple(f".{r}" for r in ADMIN_ROLES))


def parse_time(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class Permit(BaseModel):
    resource_id: str
    role: str


class Member(BaseModel):
    id: str
    name: str = ""
    kind: str = ""  # "user" or "service_account"
    project_id: str = ""  # service accounts only
    active: bool = True


class Group(BaseModel):
    id: str
    name: str
    parent_id: str
    region: str = "global"
    permits: list[Permit] = []
    members: list[Member] = []

    def admin_scopes(self) -> list[str]:
        """Tenant or project IDs on which the group holds an admin or editor role."""
        return [
            p.resource_id
            for p in self.permits
            if is_admin_role(p.role)
            and p.resource_id.startswith(("tenant-", "project-"))
        ]


class TenantUser(BaseModel):
    id: str
    name: str
    email: str = ""
    state: str = ""


class ServiceAccount(BaseModel):
    id: str
    name: str
    project_id: str = ""
    region: str = "global"
    active: bool = True


class ServiceAccountKey(BaseModel):
    id: str
    name: str
    kind: str  # "access_key", "auth_public_key" or "static_key"
    project_id: str
    region: str
    service_account_id: str = ""
    service_account_name: str = ""
    created_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    active: bool = True

    @property
    def never_expires(self) -> bool:
        return self.expires_at is None or self.expires_at.year <= 1970


class Tenant(BaseModel):
    id: str
    name: str
    region: str = "global"


class IAM(NebiusService):
    def __init__(self, provider):
        super().__init__("iam", provider)
        self.tenant = Tenant(
            id=self.tenant_id, name=provider.identity.tenant_name or self.tenant_id
        )
        self.users: dict[str, TenantUser] = {}
        self.groups: list[Group] = []
        self.service_accounts: dict[str, ServiceAccount] = {}
        self.keys: list[ServiceAccountKey] = []

        for item in self._list("tenant_users", parent_id=self.tenant_id):
            account = item.get("tenant_user_account", item)
            attributes = item.get("attributes", {}) or {}
            user = TenantUser(
                id=meta(account).get("id", ""),
                name=attributes.get("name") or attributes.get("email") or "",
                email=attributes.get("email", ""),
                state=status(account).get("state", ""),
            )
            self.users[user.id] = user

        for project_id in self.projects:
            for item in self._list("service_accounts", parent_id=project_id):
                account = ServiceAccount(
                    id=meta(item).get("id", ""),
                    name=meta(item).get("name", ""),
                    project_id=project_id,
                    region=self._region(project_id) or "global",
                    active=bool(status(item).get("active", True)),
                )
                self.service_accounts[account.id] = account

        for parent_id in [self.tenant_id, *self.projects]:
            for item in self._list("groups", parent_id=parent_id):
                self.groups.append(self._group(item, parent_id))

        for project_id in self.projects:
            region = self._region(project_id)
            for name, kind in (
                ("access_keys", "access_key"),
                ("auth_public_keys", "auth_public_key"),
                ("static_keys", "static_key"),
            ):
                for item in self._list(name, parent_id=project_id):
                    self.keys.append(self._key(item, kind, project_id, region))

    def _group(self, item: dict, parent_id: str) -> Group:
        group = Group(
            id=meta(item).get("id", ""),
            name=meta(item).get("name", ""),
            parent_id=parent_id,
            region="global"
            if parent_id == self.tenant_id
            else self._region(parent_id) or "global",
        )
        group.permits = [
            Permit(
                resource_id=spec(p).get("resource_id", ""), role=spec(p).get("role", "")
            )
            for p in self._list("access_permits", parent_id=group.id)
        ]
        for membership in self._list("group_members", parent_id=group.id):
            member_id = spec(membership).get("member_id", "")
            member_status = status(membership)
            member_meta = member_status.get("group_member_metadata", {}) or {}
            if member_id.startswith("serviceaccount-"):
                member = Member(
                    id=member_id,
                    name=member_meta.get("name", "") or member_id,
                    kind="service_account",
                    project_id=member_meta.get("parent_id", ""),
                    active=bool(
                        (member_status.get("service_account_status") or {}).get(
                            "active", True
                        )
                    ),
                )
                if member_id not in self.service_accounts:
                    self.service_accounts[member_id] = ServiceAccount(
                        id=member_id,
                        name=member.name,
                        project_id=member.project_id,
                        region=self._region(member.project_id) or "global",
                        active=member.active,
                    )
            else:
                user = self.users.get(member_id)
                state = (member_status.get("tenant_user_account_status") or {}).get(
                    "state", user.state if user else ""
                )
                member = Member(
                    id=member_id,
                    name=(user.email or user.name) if user else member_id,
                    kind="user",
                    active=state == "ACTIVE",
                )
            group.members.append(member)
        return group

    def _key(
        self, item: dict, kind: str, project_id: str, region: str
    ) -> ServiceAccountKey:
        account = (spec(item).get("account") or {}).get("service_account") or {}
        account_id = account.get("id", "")
        account_name = (
            self.service_accounts[account_id].name
            if account_id in self.service_accounts
            else account_id
        )
        item_status = status(item)
        active = item_status.get("state", "ACTIVE") == "ACTIVE"
        if kind == "static_key":
            active = bool(item_status.get("active", True))
        key_id = meta(item).get("id", "")
        return ServiceAccountKey(
            id=key_id,
            name=meta(item).get("name") or f"{account_name}/{key_id}",
            kind=kind,
            project_id=project_id,
            region=region,
            service_account_id=account_id,
            service_account_name=account_name,
            created_at=parse_time(meta(item).get("created_at", "")),
            expires_at=parse_time(
                spec(item).get("expires_at") or spec(item).get("expiresAt", "")
            ),
            active=active,
        )

    def admin_groups_of(self, member_id: str) -> list[Group]:
        return [
            g
            for g in self.groups
            if g.admin_scopes() and any(m.id == member_id for m in g.members)
        ]

    def tenant_admins(self) -> list[Member]:
        """Active users in groups holding the admin role on the tenant itself."""
        admins = {}
        for group in self.groups:
            if any(
                p.resource_id == self.tenant_id and p.role.lower() == "admin"
                for p in group.permits
            ):
                for member in group.members:
                    if member.kind == "user" and member.active:
                        admins[member.id] = member
        return list(admins.values())
