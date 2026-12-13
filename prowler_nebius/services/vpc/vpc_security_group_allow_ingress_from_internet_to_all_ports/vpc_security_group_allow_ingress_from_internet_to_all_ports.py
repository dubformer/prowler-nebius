from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.vpc.vpc_client import vpc_client


class vpc_security_group_allow_ingress_from_internet_to_all_ports(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for group in vpc_client.security_groups:
            if not group.attached_instances:
                continue
            report = CheckReportNebius(metadata=self.metadata(), resource=group)
            open_rules = [
                r.name or r.id
                for r in group.internet_ingress_rules
                if r.protocol == "ANY" and not r.ports
            ]
            if open_rules:
                report.status = "FAIL"
                report.status_extended = f"Security group {group.name} (used by {', '.join(group.attached_instances)}) allows all ports from the internet through rule(s) {', '.join(open_rules)}."
            else:
                report.status = "PASS"
                report.status_extended = f"Security group {group.name} does not allow all ports from the internet."
            findings.append(report)
        return findings
