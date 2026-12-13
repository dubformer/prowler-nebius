from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.iam.iam_client import iam_client


class iam_service_account_key_expiration_set(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for key in iam_client.keys:
            if not key.active:
                continue
            report = CheckReportNebius(metadata=self.metadata(), resource=key)
            label = f"{key.kind.replace('_', ' ')} {key.id} of service account {key.service_account_name}"
            if key.never_expires:
                report.status = "FAIL"
                report.status_extended = f"{label.capitalize()} never expires."
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"{label.capitalize()} expires on {key.expires_at:%Y-%m-%d}."
                )
            findings.append(report)
        return findings
