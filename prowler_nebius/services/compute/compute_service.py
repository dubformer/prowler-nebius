from typing import ClassVar, Optional

from pydantic.v1 import BaseModel

from prowler_nebius.lib.service import NebiusService, meta, spec, status

# Disk and filesystem types that Nebius always encrypts at rest (AES-256, cannot be turned off):
# https://docs.nebius.com/compute/storage/types
ALWAYS_ENCRYPTED_TYPES = {"NETWORK_SSD"}


class Instance(BaseModel):
    # Masked by Prowler in report resource details: user data may hold the very secrets a check looks for.
    sensitive_fields: ClassVar[tuple[str, ...]] = ("cloud_init_user_data",)

    id: str
    name: str
    project_id: str
    region: str
    state: str = ""
    public_ips: list[str] = []
    security_group_ids: list[str] = []
    interfaces_without_security_group: int = 0
    network_interfaces: int = 0
    network_ids: list[str] = []
    subnet_ids: list[str] = []
    service_account_id: str = ""
    cloud_init_user_data: str = ""


class Disk(BaseModel):
    id: str
    name: str
    project_id: str
    region: str
    kind: str = "disk"  # "disk" or "filesystem"
    type: str = ""
    encryption_type: str = ""
    attached_to: list[str] = []
    forbid_deletion: bool = False

    @property
    def encrypted(self) -> bool:
        return self.type in ALWAYS_ENCRYPTED_TYPES or self.encryption_type not in (
            "",
            "DISK_ENCRYPTION_UNSPECIFIED",
        )


class Compute(NebiusService):
    def __init__(self, provider):
        super().__init__("compute", provider)
        self.instances: list[Instance] = []
        self.disks: list[Disk] = []
        self.filesystems: list[Disk] = []
        for project_id in self.projects:
            region = self._region(project_id)
            for item in self._list("instances", parent_id=project_id):
                self.instances.append(self._instance(item, project_id, region))
            for item in self._list("disks", parent_id=project_id):
                self.disks.append(self._disk(item, project_id, region, "disk"))
            for item in self._list("filesystems", parent_id=project_id):
                self.filesystems.append(
                    self._disk(item, project_id, region, "filesystem")
                )

    @staticmethod
    def _instance(item: dict, project_id: str, region: str) -> Instance:
        interfaces = spec(item).get("network_interfaces", []) or []
        public_ips = [
            (iface.get("public_ip_address") or {}).get("address", "")
            for iface in status(item).get("network_interfaces", []) or []
        ]
        groups, without_group = [], 0
        for iface in interfaces:
            ids = [g.get("id", "") for g in iface.get("security_groups", []) or []]
            if not ids:
                without_group += 1
            groups.extend(i for i in ids if i)
        return Instance(
            id=meta(item).get("id", ""),
            name=meta(item).get("name", ""),
            project_id=project_id,
            region=region,
            state=status(item).get("state", ""),
            public_ips=[ip for ip in public_ips if ip],
            security_group_ids=sorted(set(groups)),
            interfaces_without_security_group=without_group,
            network_interfaces=len(interfaces),
            subnet_ids=[
                i.get("subnet_id", "") for i in interfaces if i.get("subnet_id")
            ],
            service_account_id=spec(item).get("service_account_id", ""),
            cloud_init_user_data=spec(item).get("cloud_init_user_data", ""),
        )

    @staticmethod
    def _disk(item: dict, project_id: str, region: str, kind: str) -> Disk:
        item_status = status(item)
        attached = [
            item_status.get("read_write_attachment", ""),
            *(item_status.get("read_only_attachments", []) or []),
            *(item_status.get("read_write_attachments", []) or []),
        ]
        encryption: Optional[dict] = spec(item).get("disk_encryption") or {}
        return Disk(
            id=meta(item).get("id", ""),
            name=meta(item).get("name", ""),
            project_id=project_id,
            region=region,
            kind=kind,
            type=spec(item).get("type", ""),
            encryption_type=encryption.get("type", ""),
            attached_to=[a for a in attached if a],
            forbid_deletion=bool(spec(item).get("forbid_deletion", False)),
        )
