from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.storage.storage_client import storage_client


class storage_bucket_insecure_endpoint_disabled(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for bucket in storage_client.buckets:
            report = CheckReportNebius(metadata=self.metadata(), resource=bucket)
            if bucket.insecure_endpoint_mode in ("", "DISABLED", "MODE_UNSPECIFIED"):
                report.status = "PASS"
                report.status_extended = (
                    f"Bucket {bucket.name} does not accept unencrypted HTTP."
                )
            else:
                report.status = "FAIL"
                report.status_extended = f"Bucket {bucket.name} accepts unencrypted HTTP (insecure endpoint mode {bucket.insecure_endpoint_mode})."
            findings.append(report)
        return findings
