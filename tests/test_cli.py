"""End to end: the real Prowler CLI, the plug-in found through entry points, the SDK replaced by FakeAPI."""

import csv
import sys

import pytest
from conftest import TENANT, build_api, reset_service_clients
from prowler.providers.common.provider import Provider

from prowler_nebius.nebius_provider import NebiusProvider


@pytest.fixture
def cli(monkeypatch, tmp_path):
    api = build_api()
    monkeypatch.setattr(
        NebiusProvider, "setup_session", staticmethod(lambda *a, **k: (api, "test"))
    )
    reset_service_clients()
    # A provider set by another test would be reused instead of building one from the CLI arguments.
    monkeypatch.setattr(Provider, "_global", None)

    def run(*args):
        from prowler.__main__ import prowler

        monkeypatch.setattr(
            sys,
            "argv",
            [
                "prowler",
                "nebius",
                "-o",
                str(tmp_path),
                "-F",
                "out",
                "-M",
                "csv",
                "html",
                "json-ocsf",
                *args,
            ],
        )
        try:
            prowler()
            code = 0
        except SystemExit as exit_info:
            code = exit_info.code or 0
        rows = list(csv.DictReader(open(tmp_path / "out.csv"), delimiter=";"))
        return code, rows

    yield run
    reset_service_clients()


def test_scan_writes_reports(cli, tmp_path):
    code, rows = cli("--ignore-exit-code-3")
    assert code == 0
    assert (tmp_path / "out.html").exists() and (tmp_path / "out.ocsf.json").exists()
    assert {r["PROVIDER"] for r in rows} == {"nebius"}
    assert {r["ACCOUNT_UID"] for r in rows} == {TENANT}
    web = [
        r
        for r in rows
        if r["CHECK_ID"] == "compute_instance_public_ip" and r["RESOURCE_NAME"] == "web"
    ]
    assert web[0]["STATUS"] == "FAIL" and web[0]["REGION"] == "eu-north1"
    assert web[0]["RESOURCE_UID"] == "computeinstance-web"


def test_mutelist_mutes_findings(cli, tmp_path):
    mutelist = tmp_path / "mutelist.yaml"
    mutelist.write_text(
        f"""Mutelist:
  Accounts:
    '{TENANT}':
      Checks:
        compute_instance_public_ip:
          Regions: ['*']
          Resources: ['web']
          Description: Public web server behind a WAF.
"""
    )
    _, rows = cli("--mutelist-file", str(mutelist), "--ignore-exit-code-3")
    web = [
        r
        for r in rows
        if r["CHECK_ID"] == "compute_instance_public_ip" and r["RESOURCE_NAME"] == "web"
    ]
    assert web[0]["MUTED"] == "True"


def test_single_check_and_exit_code(cli):
    code, rows = cli("--check", "storage_bucket_public_access")
    assert {r["CHECK_ID"] for r in rows} == {"storage_bucket_public_access"}
    assert code == 3  # failed findings without --ignore-exit-code-3
