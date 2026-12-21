"""Retry/backoff for transient 5xx during R2 -> MinIO Bronze sync."""

from __future__ import annotations

from typing import Any

import pytest
from botocore.exceptions import ClientError

from secops_lakehouse.pipelines.sync_r2_to_minio import (
    call_s3_with_retry,
    is_retryable_s3_error,
    sync_r2_date_to_s3,
)


def _client_error(code: str, status: int, operation: str) -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": ""}, "ResponseMetadata": {"HTTPStatusCode": status}},
        operation,
    )


class FakeBody:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self) -> bytes:
        return self._data


class FakePaginator:
    def __init__(self, store: dict[tuple[str, str], bytes]) -> None:
        self._store = store

    def paginate(self, Bucket: str, Prefix: str = "") -> list[dict[str, Any]]:  # noqa: N803
        contents = [
            {"Key": key, "Size": len(body)}
            for (b, key), body in sorted(self._store.items())
            if b == Bucket and key.startswith(Prefix)
        ]
        return [{"Contents": contents}] if contents else [{}]


class FakeS3:
    def __init__(self) -> None:
        self.store: dict[tuple[str, str], bytes] = {}
        self.put_failures: dict[str, list[ClientError]] = {}
        self.get_failures: dict[str, list[ClientError]] = {}
        self.put_calls: dict[str, int] = {}
        self.get_calls: dict[str, int] = {}

    def head_bucket(self, Bucket: str) -> None:  # noqa: N803
        return None

    def create_bucket(self, Bucket: str) -> None:  # noqa: N803
        return None

    def get_paginator(self, name: str) -> FakePaginator:
        assert name == "list_objects_v2"
        return FakePaginator(self.store)

    def get_object(self, Bucket: str, Key: str) -> dict[str, Any]:  # noqa: N803
        self.get_calls[Key] = self.get_calls.get(Key, 0) + 1
        queue = self.get_failures.get(Key) or []
        if queue:
            raise queue.pop(0)
        return {"Body": FakeBody(self.store[(Bucket, Key)])}

    def put_object(self, Bucket: str, Key: str, Body: bytes) -> None:  # noqa: N803
        self.put_calls[Key] = self.put_calls.get(Key, 0) + 1
        queue = self.put_failures.get(Key) or []
        if queue:
            raise queue.pop(0)
        self.store[(Bucket, Key)] = Body


def test_cloudflare_520_is_retryable() -> None:
    assert is_retryable_s3_error(_client_error("520", 520, "PutObject"))
    assert is_retryable_s3_error(_client_error("InternalError", 500, "PutObject"))
    assert not is_retryable_s3_error(_client_error("AccessDenied", 403, "PutObject"))


def test_call_s3_with_retry_backs_off_then_succeeds() -> None:
    sleeps: list[float] = []
    attempts = {"n": 0}

    def flaky() -> str:
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise _client_error("520", 520, "PutObject")
        return "ok"

    assert call_s3_with_retry(flaky, attempts=5, base_delay=1.0, sleeper=sleeps.append) == "ok"
    assert attempts["n"] == 3
    assert sleeps == [1.0, 2.0]


def test_call_s3_with_retry_does_not_retry_403() -> None:
    sleeps: list[float] = []

    def denied() -> None:
        raise _client_error("AccessDenied", 403, "PutObject")

    with pytest.raises(ClientError):
        call_s3_with_retry(denied, attempts=5, base_delay=1.0, sleeper=sleeps.append)
    assert sleeps == []


def test_sync_retries_put_520_and_copies_missing_file() -> None:
    r2 = FakeS3()
    minio = FakeS3()
    key = "20261218/batch.log.gz"
    r2.store[("cloudflare-http-logs", key)] = b"payload"
    dst = "cloudflare_http/20261218/batch.log.gz"
    minio.put_failures[dst] = [
        _client_error("520", 520, "PutObject"),
        _client_error("503", 503, "PutObject"),
    ]
    sleeps: list[float] = []

    result = sync_r2_date_to_s3(
        r2_client=r2,
        minio_client=minio,
        r2_bucket="cloudflare-http-logs",
        bucket_bronze="secops-bronze",
        date_str="20261218",
        max_workers=1,
        retry_attempts=5,
        retry_base_delay=0.5,
        sleeper=sleeps.append,
    )

    assert result["copied"] == 1
    assert result["skipped"] == 0
    assert minio.store[("secops-bronze", dst)] == b"payload"
    assert minio.put_calls[dst] == 3
    assert sleeps == [0.5, 1.0]


def test_sync_does_not_retry_put_403() -> None:
    r2 = FakeS3()
    minio = FakeS3()
    key = "20261218/batch.log.gz"
    r2.store[("cloudflare-http-logs", key)] = b"payload"
    dst = "cloudflare_http/20261218/batch.log.gz"
    minio.put_failures[dst] = [_client_error("AccessDenied", 403, "PutObject")]

    with pytest.raises(ClientError):
        sync_r2_date_to_s3(
            r2_client=r2,
            minio_client=minio,
            r2_bucket="cloudflare-http-logs",
            bucket_bronze="secops-bronze",
            date_str="20261218",
            max_workers=1,
            retry_attempts=5,
            retry_base_delay=0.0,
            sleeper=lambda _delay: None,
        )
    assert minio.put_calls[dst] == 1
    assert ("secops-bronze", dst) not in minio.store
