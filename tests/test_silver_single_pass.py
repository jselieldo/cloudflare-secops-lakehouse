"""Unit tests for Phase 4 single-pass Silver micro-batching and daily compaction."""

from __future__ import annotations

import gzip
import io
import json
from datetime import datetime, timezone

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from secops_lakehouse.detection.detector_runner import run_detector_cycle
from secops_lakehouse.pipelines.build_silver_gold import compact_silver_staging_day


class _MiniPaginator:
    def __init__(self, objects: dict[tuple[str, str], bytes]) -> None:
        self._objects = objects

    def paginate(self, Bucket: str, Prefix: str = ""):
        contents = [
            {"Key": k, "Size": len(v)}
            for (b, k), v in sorted(self._objects.items())
            if b == Bucket and k.startswith(Prefix)
        ]
        yield {"Contents": contents}


class _MiniS3:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def get_paginator(self, _op: str) -> _MiniPaginator:
        return _MiniPaginator(self.objects)

    def put_object(self, Bucket: str, Key: str, Body: bytes) -> None:
        self.objects[(Bucket, Key)] = Body

    def get_object(self, Bucket: str, Key: str) -> dict:
        if (Bucket, Key) not in self.objects:
            raise KeyError(f"NoSuchKey: {Bucket}/{Key}")
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

    def delete_object(self, Bucket: str, Key: str) -> None:
        self.objects.pop((Bucket, Key), None)


def _parquet_bytes(df: pd.DataFrame) -> bytes:
    buf = io.BytesIO()
    pq.write_table(pa.Table.from_pandas(df, preserve_index=False), buf, compression="zstd")
    return buf.getvalue()


def _gz_ndjson(rows: list[dict]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        gz.write(("\n".join(json.dumps(r) for r in rows) + "\n").encode("utf-8"))
    return buf.getvalue()


def test_detector_writes_silver_microbatch_when_enabled() -> None:
    r2 = _MiniS3()
    minio = _MiniS3()
    now = datetime(2026, 12, 26, 12, 15, 0, tzinfo=timezone.utc)
    r2.put_object(
        "cloudflare-http-logs",
        "20261226/20261226T121000Z_batch.log.gz",
        _gz_ndjson(
            [
                {
                    "EdgeStartTimestamp": "2026-12-26T12:10:00Z",
                    "RayID": "ray-single-pass-1",
                    "ZoneName": "example.com",
                    "ClientRequestSource": "eyeball",
                    "ClientIP": "203.0.113.10",
                    "ClientASN": 64500,
                    "ClientCountry": "br",
                    "ClientRegionCode": "SP",
                    "ClientCity": "Sao Paulo",
                    "ClientDeviceType": "desktop",
                    "ClientRequestHost": "app.example.com",
                    "ClientRequestURI": "/api/sales",
                    "EdgeResponseStatus": 200,
                    "SecurityAction": "",
                }
            ]
        ),
    )
    minio.put_object(
        "secops-threat-intel",
        "latest/iocs_ip.parquet",
        _parquet_bytes(pd.DataFrame(columns=["ip", "source"])),
    )
    minio.put_object(
        "secops-threat-intel",
        "latest/iocs_cidr.parquet",
        _parquet_bytes(pd.DataFrame(columns=["cidr", "source"])),
    )

    res = run_detector_cycle(
        r2_client=r2,
        minio_client=minio,
        r2_bucket="cloudflare-http-logs",
        bucket_gold="secops-gold",
        bucket_threat_intel="secops-threat-intel",
        bucket_silver="secops-silver",
        now=now,
        loki_fetcher=lambda *_a, **_k: ([], False, False),
    )
    expected_key = "http_enriched/dt=20261226/staging/part-121500000000.parquet"
    assert res["silver_microbatch_key"] == expected_key
    assert ("secops-silver", expected_key) in minio.objects
    df_written = pq.read_table(io.BytesIO(minio.objects[("secops-silver", expected_key)])).to_pandas()
    assert len(df_written) == 1
    assert df_written["RayID"].iloc[0] == "ray-single-pass-1"


def test_compact_silver_staging_merges_dedups_and_deletes_staging() -> None:
    s3 = _MiniS3()
    s3.put_object(
        "secops-silver",
        "http_enriched/dt=20261226/staging/part-001500.parquet",
        _parquet_bytes(pd.DataFrame([{"RayID": "r1", "ClientIP": "203.0.113.1"}, {"RayID": "r2", "ClientIP": "203.0.113.2"}])),
    )
    s3.put_object(
        "secops-silver",
        "http_enriched/dt=20261226/staging/part-003000.parquet",
        _parquet_bytes(pd.DataFrame([{"RayID": "r2", "ClientIP": "203.0.113.2"}, {"RayID": "r3", "ClientIP": "203.0.113.3"}])),
    )

    res = compact_silver_staging_day(s3, "secops-silver", "20261226", delete_staging=True)
    assert res["staging_files"] == 2
    assert res["rows"] == 3
    assert res["deleted_staging"] == 2
    assert ("secops-silver", "http_enriched/dt=20261226/data.parquet") in s3.objects
    assert not any("staging/" in k for (_, k) in s3.objects)


def test_compact_silver_staging_preserves_existing_daily_parquet() -> None:
    s3 = _MiniS3()
    s3.put_object(
        "secops-silver",
        "http_enriched/dt=20261226/data.parquet",
        _parquet_bytes(pd.DataFrame([{"RayID": "r0", "EdgeStartTimestamp": "2026-12-26T00:01:00Z"}])),
    )
    s3.put_object(
        "secops-silver",
        "http_enriched/dt=20261226/staging/part-235500000000.parquet",
        _parquet_bytes(pd.DataFrame([{"RayID": "r1", "EdgeStartTimestamp": "2026-12-26T23:55:00Z"}])),
    )
    res = compact_silver_staging_day(s3, "secops-silver", "20261226", delete_staging=True)
    assert res["rows"] == 2
    df_out = pq.read_table(io.BytesIO(s3.objects[("secops-silver", "http_enriched/dt=20261226/data.parquet")])).to_pandas()
    assert set(df_out["RayID"]) == {"r0", "r1"}
