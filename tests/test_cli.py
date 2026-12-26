"""Unit tests for the Airflow-optional CLI (`secops-lakehouse`)."""

from __future__ import annotations

import json
from unittest.mock import patch

from secops_lakehouse import cli


def test_cli_detector_disables_loki_when_flag_is_false(monkeypatch, capsys) -> None:
    monkeypatch.setenv("SECOPS_LOKI_ENABLED", "false")
    monkeypatch.setenv("R2_ENDPOINT_URL", "https://example.r2.cloudflarestorage.com")
    monkeypatch.setenv("R2_ACCESS_KEY_ID", "r2-key")
    monkeypatch.setenv("R2_SECRET_ACCESS_KEY", "r2-secret")
    monkeypatch.setenv("MINIO_ENDPOINT_URL", "http://localhost:9000")
    monkeypatch.setenv("MINIO_ACCESS_KEY_ID", "minio-key")
    monkeypatch.setenv("MINIO_SECRET_ACCESS_KEY", "minio-secret")

    captured: dict = {}

    def _fake_detector(**kwargs):
        captured.update(kwargs)
        return {"new_files": 0, "events": 0, "alerts_triggered": 0, "alerts_sent": 0}

    with (
        patch.object(cli, "_build_r2_client", return_value=object()),
        patch.object(cli, "_build_minio_client", return_value=object()),
        patch.object(cli, "run_detector_cycle", side_effect=_fake_detector),
    ):
        rc = cli.main(["detector"])

    assert rc == 0
    assert captured["loki_fetcher"] is not None
    assert captured["loki_fetcher"]("http://unused", "{}", None, 25) == ([], False, False)
    out = json.loads(capsys.readouterr().out)
    assert out["events"] == 0


def test_cli_daily_skips_loki_when_disabled(monkeypatch, capsys) -> None:
    monkeypatch.setenv("SECOPS_LOKI_ENABLED", "false")
    monkeypatch.setenv("MINIO_ENDPOINT_URL", "http://localhost:9000")
    monkeypatch.setenv("MINIO_ACCESS_KEY_ID", "minio-key")
    monkeypatch.setenv("MINIO_SECRET_ACCESS_KEY", "minio-secret")

    with (
        patch.object(cli, "_build_r2_client", return_value=object()),
        patch.object(cli, "_build_minio_client", return_value=object()),
        patch.object(cli, "ingest_threat_intel_to_s3", return_value={"cidrs": 1}),
        patch.object(cli, "sync_r2_date_to_s3", return_value={"copied": 1}),
        patch.object(cli, "extract_loki_to_s3") as mock_loki,
        patch.object(cli, "build_silver_and_gold_in_s3", return_value={"dq_passed": True}) as mock_build,
    ):
        rc = cli.main(["daily", "--date", "20261225", "--no-enforce-dq"])

    assert rc == 0
    mock_loki.assert_not_called()
    assert mock_build.call_args.kwargs["enforce_dq"] is False
    out = json.loads(capsys.readouterr().out)
    assert out["loki"]["skipped"] is True
    assert out["build"]["dq_passed"] is True


def test_cli_baseline_invokes_builder(monkeypatch, capsys) -> None:
    monkeypatch.setenv("MINIO_ENDPOINT_URL", "http://localhost:9000")
    monkeypatch.setenv("MINIO_ACCESS_KEY_ID", "minio-key")
    monkeypatch.setenv("MINIO_SECRET_ACCESS_KEY", "minio-secret")

    with (
        patch.object(cli, "_build_minio_client", return_value=object()),
        patch.object(cli, "build_user_baseline_from_s3", return_value={"users_in_baseline": 3}) as mock_base,
    ):
        rc = cli.main(["baseline", "--lookback-days", "14"])

    assert rc == 0
    assert mock_base.call_args.kwargs["lookback_days"] == 14
    out = json.loads(capsys.readouterr().out)
    assert out["users_in_baseline"] == 3
