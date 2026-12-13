from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.storage.storage_client import storage_client


class storage_bucket_lifecycle_management_enabled(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for bucket in storage_client.buckets:
            report = CheckReportNebius(metadata=self.metadata(), resource=bucket)
            if bucket.lifecycle_rules:
                report.status = "PASS"
                report.status_extended = f"Bucket {bucket.name} has {bucket.lifecycle_rules} lifecycle rule(s)."
            else:
                report.status = "FAIL"
                report.status_extended = f"Bucket {bucket.name} has no lifecycle rules."
            findings.append(report)
        return findings
