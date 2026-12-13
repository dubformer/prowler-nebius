from prowler.lib.mutelist.mutelist import Mutelist
from prowler.lib.outputs.utils import unroll_dict, unroll_tags

from prowler_nebius.lib.check_report import CheckReportNebius


class NebiusMutelist(Mutelist):
    """Mutelist for Nebius findings.

    ``Accounts`` keys are tenant IDs (or ``*``), ``Regions`` are Nebius regions (``eu-north1``; ``global`` for
    tenant-level resources such as IAM), ``Resources`` match resource names or IDs.
    """

    def is_finding_muted(self, finding: CheckReportNebius, tenant_id: str) -> bool:
        tags = unroll_dict(unroll_tags(finding.resource_tags))
        return self.is_muted(
            tenant_id,
            finding.check_metadata.CheckID,
            finding.region,
            finding.resource_name,
            tags,
        ) or self.is_muted(
            tenant_id,
            finding.check_metadata.CheckID,
            finding.region,
            finding.resource_id,
            tags,
        )
