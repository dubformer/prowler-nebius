from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.storage.storage_client import storage_client


class storage_bucket_versioning_enabled(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for bucket in storage_client.buckets:
            report = CheckReportNebius(metadata=self.metadata(), resource=bucket)
            if bucket.versioning_policy == "ENABLED":
                report.status = "PASS"
                report.status_extended = f"Bucket {bucket.name} has versioning enabled."
            else:
                report.status = "FAIL"
                report.status_extended = f"Bucket {bucket.name} does not have versioning enabled ({bucket.versioning_policy or 'not set'})."
            findings.append(report)
        return findings
