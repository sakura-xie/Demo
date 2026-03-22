from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """可通过环境变量覆盖，前缀为 APP_，如 APP_SECRET_KEY、APP_STORAGE_BACKEND。"""

    model_config = SettingsConfigDict(
        env_prefix="APP_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    secret_key: str = Field(default="dev-secret-key-change-me", description="应用密钥，用于会话与加密派生")
    db_url: str = Field(default="sqlite:///./data/app.db", description="数据库连接 URL")
    upload_root: str = Field(default="./data/uploads", description="本地存储根目录（仅 storage_backend=local 时使用）")
    upload_tmp_root: str = Field(default="./data/uploads/_tmp", description="断点续传分片临时目录")

    # 存储后端：local | minio | oss | s3
    storage_backend: Literal["local", "minio", "oss", "s3"] = Field(
        default="local",
        description="存储后端类型",
    )

    # MinIO（私有化部署或 S3 兼容）
    minio_endpoint: str = Field(default="localhost:9000", description="MinIO 服务地址，不含协议")
    minio_bucket: str = Field(default="files", description="MinIO Bucket 名称")
    minio_access_key: str = Field(default="minioadmin", description="MinIO Access Key")
    minio_secret_key: str = Field(default="minioadmin", description="MinIO Secret Key")
    minio_secure: bool = Field(default=False, description="是否使用 HTTPS")

    # 阿里云 OSS
    oss_endpoint: str = Field(default="oss-cn-hangzhou.aliyuncs.com", description="OSS 地域节点")
    oss_bucket: str = Field(default="", description="OSS Bucket 名称")
    oss_access_key_id: str = Field(default="", description="OSS AccessKey ID")
    oss_access_key_secret: str = Field(default="", description="OSS AccessKey Secret")

    # AWS S3（或兼容 S3 的端点）
    s3_region: str = Field(default="us-east-1", description="AWS 区域")
    s3_bucket: str = Field(default="", description="S3 Bucket 名称")
    s3_access_key_id: str = Field(default="", description="S3 Access Key ID")
    s3_secret_access_key: str = Field(default="", description="S3 Secret Access Key")
    s3_endpoint_url: str | None = Field(default=None, description="自定义 S3 端点（如 MinIO），空则不设置")


settings = Settings()
