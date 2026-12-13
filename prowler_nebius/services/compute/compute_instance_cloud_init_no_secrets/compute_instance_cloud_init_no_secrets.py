from prowler.lib.check.models import Check
from prowler.lib.utils.utils import (
    SecretsScanError,
    annotate_verified_secrets,
    detect_secrets_scan_batch,
)

from prowler_nebius.lib.check_report import CheckReportNebius
from prowler_nebius.services.compute.compute_client import compute_client


class compute_instance_cloud_init_no_secrets(Check):
    def execute(self) -> list[CheckReportNebius]:
        findings = []
        config = compute_client.audit_config
        instances = list(compute_client.instances)
        payloads = {
            index: instance.cloud_init_user_data
            for index, instance in enumerate(instances)
            if instance.cloud_init_user_data
        }
        scan_error = None
        try:
            results = (
                detect_secrets_scan_batch(
                    payloads,
                    excluded_secrets=config.get("secrets_ignore_patterns", []),
                    validate=config.get("secrets_validate", False),
                    confidence=config.get("secrets_confidence", "low"),
                )
                if payloads
                else {}
            )
        except SecretsScanError as error:
            results, scan_error = {}, error

        for index, instance in enumerate(instances):
            report = CheckReportNebius(metadata=self.metadata(), resource=instance)
            if not instance.cloud_init_user_data:
                report.status = "PASS"
                report.status_extended = (
                    f"Instance {instance.name} has no cloud-init user data."
                )
            elif scan_error:
                report.status = "MANUAL"
                report.status_extended = f"Could not scan cloud-init user data of instance {instance.name} for secrets: {scan_error}; manual review is required."
            elif results.get(index):
                secrets = results[index]
                found = ", ".join(
                    f"{s['type']} on line {s['line_number']}" for s in secrets
                )
                report.status = "FAIL"
                report.status_extended = f"Potential secret found in cloud-init user data of instance {instance.name} -> {found}."
                annotate_verified_secrets(report, secrets)
            else:
                report.status = "PASS"
                report.status_extended = f"No secrets found in cloud-init user data of instance {instance.name}."
            findings.append(report)
        return findings
