from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.compute.compute_client import compute_client


class compute_disk_deletion_protection_enabled(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for disk in compute_client.disks:
            report = CheckReportNebius(metadata=self.metadata(), resource=disk)
            if disk.forbid_deletion:
                report.status = "PASS"
                report.status_extended = (
                    f"Disk {disk.name} has deletion protection enabled."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"Disk {disk.name} does not have deletion protection enabled."
                )
            findings.append(report)
        return findings
