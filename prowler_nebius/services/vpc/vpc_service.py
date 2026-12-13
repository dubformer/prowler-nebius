from pydantic.v1 import BaseModel

from prowler_nebius.lib.service import NebiusService, meta, spec, status

INTERNET_CIDRS = {"0.0.0.0/0", "::/0"}


class SecurityRule(BaseModel):
    id: str
    name: str
    access: str = ""  # ALLOW or DENY
    direction: str = ""  # INGRESS or EGRESS
    protocol: str = ""  # ANY, TCP, UDP, ICMP
    priority: int = 0
    source_cidrs: list[str] = []
    source_security_group_id: str = ""
    ports: list[int] = []  # empty = all ports

    @property
    def from_internet(self) -> bool:
        """An ingress rule admits the internet when it lists 0.0.0.0/0 or ::/0, or has no source at all."""
        if self.direction != "INGRESS":
            return False
        if self.source_security_group_id:
            return False
        return not self.source_cidrs or bool(INTERNET_CIDRS & set(self.source_cidrs))

    def opens(self, port: int, protocol: str = "TCP") -> bool:
        return (
            self.access == "ALLOW"
            and self.protocol in ("ANY", protocol)
            and (not self.ports or port in self.ports)
        )


class SecurityGroup(BaseModel):
    id: str
    name: str
    project_id: str
    region: str
    network_id: str = ""
    default: bool = False
    rules: list[SecurityRule] = []
    attached_instances: list[
        str
    ] = []  # names of instances whose interfaces use the group

    @property
    def internet_ingress_rules(self) -> list[SecurityRule]:
        return [r for r in self.rules if r.access == "ALLOW" and r.from_internet]


class VPC(NebiusService):
    def __init__(self, provider):
        super().__init__("vpc", provider)
        self.security_groups: list[SecurityGroup] = []
        for project_id in self.projects:
            region = self._region(project_id)
            for item in self._list("security_groups", parent_id=project_id):
                group = SecurityGroup(
                    id=meta(item).get("id", ""),
                    name=meta(item).get("name", ""),
                    project_id=project_id,
                    region=region,
                    network_id=spec(item).get("network_id", ""),
                    default=bool(status(item).get("default", False)),
                )
                group.rules = [
                    self._rule(rule)
                    for rule in self._list("security_rules", parent_id=group.id)
                ]
                self.security_groups.append(group)

    @staticmethod
    def _rule(item: dict) -> SecurityRule:
        rule_spec, rule_status = spec(item), status(item)
        ingress = rule_spec.get("ingress")
        egress = rule_spec.get("egress")
        direction = rule_status.get("direction") or (
            "INGRESS" if ingress is not None else "EGRESS" if egress is not None else ""
        )
        ingress = ingress or {}
        return SecurityRule(
            id=meta(item).get("id", ""),
            name=meta(item).get("name", ""),
            access=rule_spec.get("access", ""),
            direction=direction,
            protocol=rule_spec.get("protocol", "ANY") or "ANY",
            priority=int(rule_spec.get("priority", 0) or 0),
            source_cidrs=ingress.get("source_cidrs", []) or [],
            source_security_group_id=ingress.get("source_security_group_id", ""),
            ports=[int(p) for p in ingress.get("destination_ports", []) or []],
        )

    def link_instances(self, instances) -> None:
        """Record which instances use each group; interfaces without a group use the network's default group."""
        default_by_project = {
            g.project_id: g for g in self.security_groups if g.default
        }
        by_id = {g.id: g for g in self.security_groups}
        for instance in instances:
            for group_id in instance.security_group_ids:
                if group_id in by_id:
                    by_id[group_id].attached_instances.append(instance.name)
            if instance.interfaces_without_security_group:
                default = default_by_project.get(instance.project_id)
                if default:
                    default.attached_instances.append(instance.name)
