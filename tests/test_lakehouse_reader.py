"""Unit tests for the S3/MinIO Lakehouse reader helpers."""

import pytest

from secops_lakehouse.storage.lakehouse_reader import S3LakehouseConfig, build_parquet_source_sql


def test_s3_config_from_env_returns_none_when_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MINIO_ENDPOINT", raising=False)
    monkeypatch.delenv("MINIO_ACCESS_KEY", raising=False)
    monkeypatch.delenv("MINIO_SECRET_KEY", raising=False)
    assert S3LakehouseConfig.from_env() is None


def test_s3_config_from_env_normalizes_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MINIO_ENDPOINT", "http://minio:9000/")
    monkeypatch.setenv("MINIO_ACCESS_KEY", "ro-user")
    monkeypatch.setenv("MINIO_SECRET_KEY", "ro-secret")
    monkeypatch.setenv("MINIO_SECURE", "false")

    cfg = S3LakehouseConfig.from_env()
    assert cfg is not None
    assert cfg.endpoint_host == "minio:9000"
    assert cfg.endpoint_url == "http://minio:9000"
    assert cfg.secure is False


def test_build_parquet_source_sql_supports_glob_and_uri_list() -> None:
    sql_glob = build_parquet_source_sql("demo_data/silver/*.parquet")
    assert sql_glob == "read_parquet('demo_data/silver/*.parquet', union_by_name=true)"

    sql_list = build_parquet_source_sql(
        ["s3://secops-silver/http_enriched/dt=20261213/data.parquet", "s3://secops-silver/http_enriched/dt=20261214/data.parquet"]
    )
    assert "s3://secops-silver/http_enriched/dt=20261213/data.parquet" in sql_list
    assert "s3://secops-silver/http_enriched/dt=20261214/data.parquet" in sql_list
    assert sql_list.startswith("read_parquet([")

    with pytest.raises(ValueError):
        build_parquet_source_sql([])
