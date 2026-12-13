from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.kms.kms_client import kms_client


class kms_key_rotation_enabled(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        max_days = kms_client.audit_config.get("max_kms_key_rotation_days", 365)
        for key in kms_client.keys:
            report = CheckReportNebius(metadata=self.metadata(), resource=key)
            days = key.rotation_period_seconds // 86400
            if not key.rotation_period_seconds:
                report.status = "FAIL"
                report.status_extended = (
                    f"KMS key {key.name} has no automatic rotation."
                )
            elif days > max_days:
                report.status = "FAIL"
                report.status_extended = f"KMS key {key.name} rotates every {days} days (more than {max_days})."
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"KMS key {key.name} rotates every {days} days."
                )
            findings.append(report)
        return findings
