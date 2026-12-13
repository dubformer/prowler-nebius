from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.compute.compute_client import compute_client


class compute_instance_public_ip(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for instance in compute_client.instances:
            report = CheckReportNebius(metadata=self.metadata(), resource=instance)
            if instance.public_ips:
                report.status = "FAIL"
                report.status_extended = f"Instance {instance.name} has public IP address(es) {', '.join(instance.public_ips)}."
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Instance {instance.name} has no public IP address."
                )
            findings.append(report)
        return findings
