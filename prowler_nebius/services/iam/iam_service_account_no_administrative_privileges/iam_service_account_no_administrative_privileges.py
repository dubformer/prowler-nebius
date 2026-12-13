from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.iam.iam_client import iam_client


class iam_service_account_no_administrative_privileges(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for account in iam_client.service_accounts.values():
            report = CheckReportNebius(metadata=self.metadata(), resource=account)
            groups = iam_client.admin_groups_of(account.id)
            if groups:
                described = ", ".join(
                    f"{g.name} ({', '.join(p.role + ' on ' + p.resource_id for p in g.permits if p.resource_id in g.admin_scopes())})"
                    for g in groups
                )
                report.status = "FAIL"
                report.status_extended = f"Service account {account.name} has administrative privileges through group(s) {described}."
            else:
                report.status = "PASS"
                report.status_extended = f"Service account {account.name} has no admin or editor role on a tenant or project."
            findings.append(report)
        return findings
