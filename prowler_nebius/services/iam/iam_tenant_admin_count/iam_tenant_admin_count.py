from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.iam.iam_client import iam_client


class iam_tenant_admin_count(Check):
    def execute(self) -> list[CheckReportNebius]:
        minimum = iam_client.audit_config.get("min_tenant_admins", 2)
        maximum = iam_client.audit_config.get("max_tenant_admins", 4)
        admins = iam_client.tenant_admins()
        names = ", ".join(sorted(a.name for a in admins)) or "none"
        report = CheckReportNebius(metadata=self.metadata(), resource=iam_client.tenant)
        if minimum <= len(admins) <= maximum:
            report.status = "PASS"
            report.status_extended = f"Tenant {iam_client.tenant.name} has {len(admins)} active administrators: {names}."
        else:
            report.status = "FAIL"
            report.status_extended = f"Tenant {iam_client.tenant.name} has {len(admins)} active administrators ({names}); expected {minimum} to {maximum}."
        return [report]
