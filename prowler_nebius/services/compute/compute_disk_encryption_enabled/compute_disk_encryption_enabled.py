from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.compute.compute_client import compute_client


class compute_disk_encryption_enabled(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for disk in [*compute_client.disks, *compute_client.filesystems]:
            report = CheckReportNebius(metadata=self.metadata(), resource=disk)
            if disk.encrypted:
                report.status = "PASS"
                report.status_extended = f"{disk.kind.capitalize()} {disk.name} ({disk.type}) is encrypted at rest."
            else:
                report.status = "FAIL"
                report.status_extended = f"{disk.kind.capitalize()} {disk.name} ({disk.type}) is not encrypted at rest."
            findings.append(report)
        return findings
