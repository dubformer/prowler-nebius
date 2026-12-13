from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.mk8s.mk8s_client import mk8s_client


class mk8s_cluster_audit_logs_enabled(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for cluster in mk8s_client.clusters:
            report = CheckReportNebius(metadata=self.metadata(), resource=cluster)
            if cluster.audit_logs:
                report.status = "PASS"
                report.status_extended = (
                    f"Cluster {cluster.name} has control plane audit logs enabled."
                )
            else:
                report.status = "FAIL"
                report.status_extended = f"Cluster {cluster.name} does not have control plane audit logs enabled."
            findings.append(report)
        return findings
