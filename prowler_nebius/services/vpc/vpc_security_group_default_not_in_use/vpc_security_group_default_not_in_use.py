from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.vpc.vpc_client import vpc_client


class vpc_security_group_default_not_in_use(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for group in vpc_client.security_groups:
            if not group.default:
                continue
            report = CheckReportNebius(metadata=self.metadata(), resource=group)
            if group.attached_instances:
                report.status = "FAIL"
                report.status_extended = f"Default security group {group.name} is used by instance(s) {', '.join(group.attached_instances)}."
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Default security group {group.name} is not used by any instance."
                )
            findings.append(report)
        return findings
