from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.storage.storage_client import storage_client


class storage_bucket_public_access(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for bucket in storage_client.buckets:
            report = CheckReportNebius(metadata=self.metadata(), resource=bucket)
            reasons = []
            if bucket.anonymous_access:
                reasons.append("anonymous access is enabled")
            if bucket.anonymous_policy_rules:
                reasons.append(
                    f"{bucket.anonymous_policy_rules} bucket policy rule(s) grant anonymous access"
                )
            if reasons:
                report.status = "FAIL"
                report.status_extended = f"Bucket {bucket.name} is publicly accessible: {'; '.join(reasons)}."
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Bucket {bucket.name} does not allow anonymous access."
                )
            findings.append(report)
        return findings
