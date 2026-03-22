from __future__ import annotations

import os
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from app.config import settings


@dataclass(frozen=True)
class StoredFile:
    """存储对象标识：key 为对象键（对象存储）或文件名（本地），absolute_path 仅本地有意义。"""
    key: str
    absolute_path: str


class StorageBackend:
    """
    存储后端抽象层：
    - 本地：LocalStorage，按用户目录写文件
    - 对象存储：MinIO / 阿里云 OSS / AWS S3，按 user_id/object_name 为 key 存取
    统一通过 write_content / read_content 读写字节，便于切换后端。
    """

    def allocate_path(self, user_id: int, object_name: str) -> StoredFile:
        """为对象分配存储位置，返回 StoredFile（key 用于后续 read_content/delete）。"""
        raise NotImplementedError

    def write_content(self, user_id: int, key: str, data: bytes) -> None:
        """写入完整内容（如加密后的密文）。"""
        raise NotImplementedError

    def read_content(self, user_id: int, key: str) -> bytes:
        """读取完整内容，不存在或失败时应抛异常。"""
        raise NotImplementedError

    def resolve_path(self, user_id: int, key: str) -> str:
        """本地存储返回绝对路径；对象存储可返回 key（仅兼容旧逻辑，读写请用 read_content/write_content）。"""
        raise NotImplementedError

    def delete(self, user_id: int, key: str) -> None:
        """删除对象。"""
        raise NotImplementedError


def _object_key(user_id: int, key: str) -> str:
    """对象存储中按用户隔离的 key：{user_id}/{key}"""
    return f"{user_id}/{key}"


class LocalStorage(StorageBackend):
    """本地磁盘存储，按 upload_root/{user_id}/ 目录存放文件。"""

    def __init__(self, root: str):
        self.root = Path(root)
        os.makedirs(self.root, exist_ok=True)

    def _user_dir(self, user_id: int) -> Path:
        d = self.root / str(user_id)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def allocate_path(self, user_id: int, object_name: str) -> StoredFile:
        dest = self._user_dir(user_id) / object_name
        return StoredFile(key=object_name, absolute_path=str(dest))

    def write_content(self, user_id: int, key: str, data: bytes) -> None:
        path = Path(self.resolve_path(user_id, key))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def read_content(self, user_id: int, key: str) -> bytes:
        path = Path(self.resolve_path(user_id, key))
        if not path.exists():
            raise FileNotFoundError(f"存储文件不存在: {key}")
        return path.read_bytes()

    def resolve_path(self, user_id: int, key: str) -> str:
        p = self._user_dir(user_id) / key
        return str(p)

    def delete(self, user_id: int, key: str) -> None:
        p = Path(self.resolve_path(user_id, key))
        if p.exists():
            p.unlink()


class MinIOStorage(StorageBackend):
    """MinIO 或任意 S3 兼容私有化部署。"""

    def __init__(self, endpoint: str, bucket: str, access_key: str, secret_key: str, secure: bool = False):
        from minio import Minio
        self._client = Minio(
            endpoint=endpoint,
            access_key=access_key,
            secret_key=secret_key,
            secure=secure,
        )
        self._bucket = bucket
        self._ensure_bucket()

    def _ensure_bucket(self) -> None:
        if not self._client.bucket_exists(self._bucket):
            self._client.make_bucket(self._bucket)

    def allocate_path(self, user_id: int, object_name: str) -> StoredFile:
        key = _object_key(user_id, object_name)
        return StoredFile(key=object_name, absolute_path=key)

    def write_content(self, user_id: int, key: str, data: bytes) -> None:
        object_name = _object_key(user_id, key)
        self._client.put_object(
            bucket_name=self._bucket,
            object_name=object_name,
            data=BytesIO(data),
            length=len(data),
        )

    def read_content(self, user_id: int, key: str) -> bytes:
        from minio.error import S3Error
        object_name = _object_key(user_id, key)
        try:
            resp = self._client.get_object(self._bucket, object_name)
            try:
                return resp.read()
            finally:
                resp.close()
        except S3Error as e:
            if e.code == "NoSuchKey":
                raise FileNotFoundError(f"存储对象不存在: {key}") from e
            raise

    def resolve_path(self, user_id: int, key: str) -> str:
        return _object_key(user_id, key)

    def delete(self, user_id: int, key: str) -> None:
        object_name = _object_key(user_id, key)
        self._client.remove_object(self._bucket, object_name)


class OSSStorage(StorageBackend):
    """阿里云 OSS 存储。"""

    def __init__(self, endpoint: str, bucket: str, access_key_id: str, access_key_secret: str):
        import oss2
        self._auth = oss2.Auth(access_key_id, access_key_secret)
        self._bucket_name = bucket
        self._endpoint = endpoint.rstrip("/").replace("https://", "").replace("http://", "")
        self._bucket = oss2.Bucket(self._auth, f"https://{self._endpoint}", bucket)

    def allocate_path(self, user_id: int, object_name: str) -> StoredFile:
        key = _object_key(user_id, object_name)
        return StoredFile(key=object_name, absolute_path=key)

    def write_content(self, user_id: int, key: str, data: bytes) -> None:
        object_name = _object_key(user_id, key)
        self._bucket.put_object(object_name, data)

    def read_content(self, user_id: int, key: str) -> bytes:
        import oss2
        object_name = _object_key(user_id, key)
        try:
            result = self._bucket.get_object(object_name)
            try:
                return result.read()
            finally:
                result.close()
        except oss2.exceptions.NoSuchKey:
            raise FileNotFoundError(f"存储对象不存在: {key}")

    def resolve_path(self, user_id: int, key: str) -> str:
        return _object_key(user_id, key)

    def delete(self, user_id: int, key: str) -> None:
        object_name = _object_key(user_id, key)
        self._bucket.delete_object(object_name)


class S3Storage(StorageBackend):
    """AWS S3 或兼容 S3 的存储（如 MinIO 通过 endpoint_url 也可用此后端）。"""

    def __init__(
        self,
        region: str,
        bucket: str,
        access_key_id: str,
        secret_access_key: str,
        endpoint_url: str | None = None,
    ):
        import boto3
        kwargs = {
            "region_name": region,
            "aws_access_key_id": access_key_id,
            "aws_secret_access_key": secret_access_key,
        }
        if endpoint_url:
            kwargs["endpoint_url"] = endpoint_url
        self._client = boto3.client("s3", **kwargs)
        self._bucket = bucket

    def allocate_path(self, user_id: int, object_name: str) -> StoredFile:
        key = _object_key(user_id, object_name)
        return StoredFile(key=object_name, absolute_path=key)

    def write_content(self, user_id: int, key: str, data: bytes) -> None:
        object_name = _object_key(user_id, key)
        self._client.put_object(Bucket=self._bucket, Key=object_name, Body=data)

    def read_content(self, user_id: int, key: str) -> bytes:
        import botocore.exceptions
        object_name = _object_key(user_id, key)
        try:
            resp = self._client.get_object(Bucket=self._bucket, Key=object_name)
            return resp["Body"].read()
        except botocore.exceptions.ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchKey":
                raise FileNotFoundError(f"存储对象不存在: {key}") from e
            raise

    def resolve_path(self, user_id: int, key: str) -> str:
        return _object_key(user_id, key)

    def delete(self, user_id: int, key: str) -> None:
        object_name = _object_key(user_id, key)
        self._client.delete_object(Bucket=self._bucket, Key=object_name)


def get_storage() -> StorageBackend:
    """
    根据配置返回当前存储后端实例。
    可通过环境变量或配置文件设置 storage_backend = local | minio | oss | s3。
    """
    backend = settings.storage_backend
    if backend == "local":
        return LocalStorage(settings.upload_root)
    if backend == "minio":
        return MinIOStorage(
            endpoint=settings.minio_endpoint,
            bucket=settings.minio_bucket,
            access_key=settings.minio_access_key,
            secret_key=settings.minio_secret_key,
            secure=settings.minio_secure,
        )
    if backend == "oss":
        return OSSStorage(
            endpoint=settings.oss_endpoint,
            bucket=settings.oss_bucket,
            access_key_id=settings.oss_access_key_id,
            access_key_secret=settings.oss_access_key_secret,
        )
    if backend == "s3":
        return S3Storage(
            region=settings.s3_region,
            bucket=settings.s3_bucket,
            access_key_id=settings.s3_access_key_id,
            secret_access_key=settings.s3_secret_access_key,
            endpoint_url=settings.s3_endpoint_url,
        )
    raise ValueError(f"不支持的存储后端: {backend}")
