from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.compute.compute_client import compute_client


class compute_disk_in_use(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for disk in compute_client.disks:
            report = CheckReportNebius(metadata=self.metadata(), resource=disk)
            if disk.attached_to:
                report.status = "PASS"
                report.status_extended = (
                    f"Disk {disk.name} is attached to {', '.join(disk.attached_to)}."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"Disk {disk.name} is not attached to any instance."
                )
            findings.append(report)
        return findings
