# prowler-nebius

A [Nebius AI Cloud](https://nebius.com) provider for [Prowler](https://github.com/prowler-cloud/prowler), packaged as a
plug-in. Prowler finds it through Python entry points, so it runs as `prowler nebius` next to the built-in providers,
with the same outputs (CSV, HTML, JSON-OCSF), mutelist and exit codes. No fork of Prowler is needed.

The provider only reads: it lists resources through the official [Nebius Python SDK](https://pypi.org/project/nebius/)
and never changes anything.

## Install

```bash
pip install prowler prowler-nebius   # or: uv pip install ...
prowler nebius --help
```

Tested with Prowler 5.53 and 5.55, on Python 3.12 and 3.13. The plug-in contract is new in Prowler, so the dependency range
is pinned; raise it after testing a new Prowler release.

## Authenticate

One of, in this order:

1. **Service account credentials file**: `--credentials-file sa.json` (or `NEBIUS_CREDENTIALS_FILE`).
2. **IAM token** in `NEBIUS_IAM_TOKEN`, for example from the CLI you are already signed in with:
   ```bash
   export NEBIUS_IAM_TOKEN=$(nebius iam get-access-token)
   ```
3. **Nebius CLI profile** from `~/.nebius/config.yaml`: `--profile <name>` (or `NEBIUS_PROFILE`).

The principal needs read access to the tenant and its projects, for example the `viewer` role on the tenant.

## Scope

One run audits one **tenant**: its IAM (groups, members, access permits, users) and the resources of its projects.

```bash
prowler nebius                                      # the only active tenant, all its projects
prowler nebius --tenant-id tenant-e00...            # needed when several active tenants are visible
prowler nebius --tenant-id tenant-e00... --project-id project-e00... project-e01...
```

In findings, the **account** is the tenant ID and the **region** is the project's region (`eu-north1`); tenant-level
resources use `global`.

## Checks

23 checks in 6 services. Where Prowler has the same check for GCP (or AWS), the Nebius check follows its logic,
severity and wording.

| Check | Severity | Counterpart |
|---|---|---|
| `compute_instance_public_ip` | high | GCP `compute_instance_public_ip` |
| `compute_instance_cloud_init_no_secrets` | critical | AWS `ec2_instance_secrets_user_data` |
| `compute_instance_single_network_interface` | low | GCP `compute_instance_single_network_interface` |
| `compute_disk_encryption_enabled` | medium | GCP `compute_instance_encryption_with_csek_enabled` |
| `compute_disk_in_use` | low | Nebius-specific: disks left by deleted instances |
| `compute_disk_deletion_protection_enabled` | low | GCP `compute_instance_deletion_protection_enabled` |
| `vpc_security_group_ssh_access_from_the_internet_allowed` | critical | GCP `compute_firewall_ssh_access_from_the_internet_allowed` |
| `vpc_security_group_rdp_access_from_the_internet_allowed` | critical | GCP `compute_firewall_rdp_access_from_the_internet_allowed` |
| `vpc_security_group_allow_ingress_from_internet_to_all_ports` | high | AWS `ec2_securitygroup_allow_ingress_from_internet_to_all_ports` |
| `vpc_security_group_allow_ingress_from_internet_to_any_port` | high | AWS `ec2_securitygroup_allow_ingress_from_internet_to_any_port` |
| `vpc_security_group_default_not_in_use` | medium | GCP `compute_network_default_in_use` |
| `iam_service_account_no_administrative_privileges` | medium | GCP `iam_sa_no_administrative_privileges` |
| `iam_service_account_key_rotated_90_days` | medium | GCP `iam_sa_user_managed_key_rotate_90_days` |
| `iam_service_account_key_expiration_set` | low | Nebius-specific: keys without expiry |
| `iam_tenant_admin_count` | medium | Google Workspace `directory_super_admin_count` |
| `storage_bucket_public_access` | high | GCP `cloudstorage_bucket_public_access` |
| `storage_bucket_versioning_enabled` | medium | GCP `cloudstorage_bucket_versioning_enabled` |
| `storage_bucket_lifecycle_management_enabled` | low | GCP `cloudstorage_bucket_lifecycle_management_enabled` |
| `storage_bucket_object_audit_logging_enabled` | medium | GCP `cloudstorage_bucket_logging_enabled` |
| `storage_bucket_insecure_endpoint_disabled` | medium | Nebius-specific: plain-HTTP bucket endpoint |
| `kms_key_rotation_enabled` | medium | GCP `kms_key_rotation_enabled` |
| `mk8s_cluster_public_endpoint_restricted` | high | Nebius-specific: Kubernetes API exposure |
| `mk8s_cluster_audit_logs_enabled` | medium | Nebius-specific: Kubernetes API audit logs |

Notes on the logic:

- **Security group checks** look at groups used by at least one instance. An interface without a security group uses
  the network's default group, which Nebius creates with an allow-all rule that cannot be edited. Rules are read as
  written: an `ALLOW` ingress rule without sources admits any address, without ports covers all ports. `DENY` rules
  and priorities are not evaluated, so a FAIL may be shadowed by a higher-priority deny.
- **Disk encryption**: Network SSD disks and filesystems are always encrypted by Nebius
  ([docs](https://docs.nebius.com/compute/storage/types)); other types pass only with disk encryption enabled.
- **Admin privileges** are the `admin` and `editor` roles (and `*.admin`, `*.editor`) granted to a group on the tenant or
  a project.
- **Secrets in cloud-init** are found with Prowler's own scanner (Kingfisher), as for AWS user data, and the user data is
  masked in report details.

## Configuration

Options read from the `nebius:` section of the Prowler config file (`--config-file`):

| Option | Default | Used by |
|---|---|---|
| `max_service_account_key_age_days` | 90 | `iam_service_account_key_rotated_90_days` |
| `min_tenant_admins`, `max_tenant_admins` | 2, 4 | `iam_tenant_admin_count` |
| `max_kms_key_rotation_days` | 365 | `kms_key_rotation_enabled` |
| `secrets_ignore_patterns`, `secrets_confidence`, `secrets_validate` | `[]`, `low`, `false` | `compute_instance_cloud_init_no_secrets` |

## Mutelist

Standard Prowler mutelist; `Accounts` keys are tenant IDs, `Resources` match resource names or IDs:

```yaml
Mutelist:
  Accounts:
    'tenant-e00...':
      Checks:
        compute_instance_public_ip:
          Regions: ['eu-north1']
          Resources: ['gpu-.*']
          Description: GPU hosts need public IPs; their security group admits only the backend servers.
```

```bash
prowler nebius --tenant-id tenant-e00... --mutelist-file mutelist-nebius.yaml
```

## Development

```bash
uv venv && uv pip install -e '.[test]'
pytest
```

Tests do not touch the network: `tests/fake_api.py` stands in for the SDK and serves resources in the same JSON shape
as `nebius ... --format json`; `tests/test_cli.py` runs the real Prowler CLI on top of it.

A check is a folder `prowler_nebius/services/<service>/<check_id>/` with `<check_id>.py` and
`<check_id>.metadata.json`, plus an entry under `[project.entry-points."prowler.checks.nebius"]` in `pyproject.toml`
(a test fails if one is missing).

## License

Apache-2.0, like Prowler.
