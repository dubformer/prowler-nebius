from datetime import datetime, timezone

from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.iam.iam_client import iam_client


class iam_service_account_key_rotated_90_days(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        max_age = iam_client.audit_config.get("max_service_account_key_age_days", 90)
        now = datetime.now(timezone.utc)
        for key in iam_client.keys:
            if not key.active:
                continue
            report = CheckReportNebius(metadata=self.metadata(), resource=key)
            label = f"{key.kind.replace('_', ' ')} {key.id} of service account {key.service_account_name}"
            if key.created_at is None:
                report.status = "MANUAL"
                report.status_extended = f"Creation time of {label} is unknown."
            else:
                age = (now - key.created_at).days
                if age > max_age:
                    report.status = "FAIL"
                    report.status_extended = f"{label.capitalize()} was created {age} days ago (more than {max_age})."
                else:
                    report.status = "PASS"
                    report.status_extended = (
                        f"{label.capitalize()} was created {age} days ago."
                    )
            findings.append(report)
        return findings
