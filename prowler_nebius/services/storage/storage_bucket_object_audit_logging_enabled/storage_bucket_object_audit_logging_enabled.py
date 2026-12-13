from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.storage.storage_client import storage_client


class storage_bucket_object_audit_logging_enabled(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for bucket in storage_client.buckets:
            report = CheckReportNebius(metadata=self.metadata(), resource=bucket)
            if bucket.object_audit_logging in ("ALL", "MUTATE_ONLY"):
                report.status = "PASS"
                report.status_extended = f"Bucket {bucket.name} has object audit logging enabled ({bucket.object_audit_logging})."
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"Bucket {bucket.name} does not have object audit logging enabled."
                )
            findings.append(report)
        return findings
