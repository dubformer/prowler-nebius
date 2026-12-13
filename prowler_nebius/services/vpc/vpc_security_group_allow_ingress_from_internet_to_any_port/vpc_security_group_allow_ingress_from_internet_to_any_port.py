from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.vpc.vpc_client import vpc_client


class vpc_security_group_allow_ingress_from_internet_to_any_port(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for group in vpc_client.security_groups:
            if not group.attached_instances:
                continue
            report = CheckReportNebius(metadata=self.metadata(), resource=group)
            rules = group.internet_ingress_rules
            if rules:
                described = ", ".join(
                    f"{r.name or r.id} ({r.protocol} {','.join(str(p) for p in r.ports) or 'all ports'})"
                    for r in rules
                )
                report.status = "FAIL"
                report.status_extended = f"Security group {group.name} (used by {', '.join(group.attached_instances)}) allows traffic from the internet: {described}."
            else:
                report.status = "PASS"
                report.status_extended = f"Security group {group.name} does not allow any traffic from the internet."
            findings.append(report)
        return findings
