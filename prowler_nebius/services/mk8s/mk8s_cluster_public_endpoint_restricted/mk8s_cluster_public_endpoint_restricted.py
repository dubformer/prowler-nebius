from prowler.lib.check.models import Check

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.mk8s.mk8s_client import mk8s_client

INTERNET = {"0.0.0.0/0", "::/0"}


class mk8s_cluster_public_endpoint_restricted(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        for cluster in mk8s_client.clusters:
            report = CheckReportNebius(metadata=self.metadata(), resource=cluster)
            cidrs = cluster.public_endpoint_allowed_cidrs
            if not cluster.public_endpoint:
                report.status = "PASS"
                report.status_extended = (
                    f"Cluster {cluster.name} has no public API endpoint."
                )
            elif cidrs and not INTERNET & set(cidrs):
                report.status = "PASS"
                report.status_extended = f"Cluster {cluster.name} has a public API endpoint limited to {', '.join(cidrs)}."
            else:
                report.status = "FAIL"
                report.status_extended = f"Cluster {cluster.name} has a public API endpoint open to any address."
            findings.append(report)
        return findings
