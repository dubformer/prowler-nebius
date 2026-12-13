from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.compute.compute_client import compute_client


class compute_instance_single_network_interface(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for instance in compute_client.instances:
            report = CheckReportNebius(metadata=self.metadata(), resource=instance)
            if instance.network_interfaces > 1:
                report.status = "FAIL"
                report.status_extended = f"Instance {instance.name} has {instance.network_interfaces} network interfaces."
            else:
                report.status = "PASS"
                report.status_extended = f"Instance {instance.name} has {instance.network_interfaces} network interface."
            findings.append(report)
        return findings
