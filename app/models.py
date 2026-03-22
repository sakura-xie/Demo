from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    files: Mapped[list["FileObject"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    share_records: Mapped[list["ShareRecord"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    upload_sessions: Mapped[list["UploadSession"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class FileObject(Base):
    __tablename__ = "files"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True, nullable=False)
    original_name: Mapped[str] = mapped_column(String(255), nullable=False)
    storage_name: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(255), default="application/octet-stream", nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    owner: Mapped[User] = relationship(back_populates="files")
    shares: Mapped[list["ShareRecord"]] = relationship(back_populates="file", cascade="all, delete-orphan")


class ShareRecord(Base):
    """分享记录：带签名的分享链接 + 有效期 + 可选提取码。"""

    __tablename__ = "share_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    file_id: Mapped[int] = mapped_column(ForeignKey("files.id"), index=True, nullable=False)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    extraction_code_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)  # 空表示无需提取码
    download_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_downloads: Mapped[int] = mapped_column(Integer, default=0, nullable=False)  # 0 表示不限制
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    file: Mapped[FileObject] = relationship(back_populates="shares")
    owner: Mapped[User] = relationship(back_populates="share_records")

    def is_expired(self) -> bool:
        return datetime.utcnow() > self.expires_at

    def is_download_limit_reached(self) -> bool:
        return self.max_downloads > 0 and self.download_count >= self.max_downloads


class UploadSession(Base):
    """断点续传上传会话：分片临时存储，完成后合并加密写入正式存储。"""

    __tablename__ = "upload_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    upload_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True, nullable=False)
    original_name: Mapped[str] = mapped_column(String(255), nullable=False)
    chunk_size: Mapped[int] = mapped_column(Integer, nullable=False)
    total_chunks: Mapped[int] = mapped_column(Integer, nullable=False)
    content_type: Mapped[str] = mapped_column(String(255), default="application/octet-stream", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="uploading", nullable=False)  # uploading / completed / aborted
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    user: Mapped["User"] = relationship(back_populates="upload_sessions")


class AuditLog(Base):
    """审计日志：记录谁在何时对哪个文件执行了何种操作及源 IP。"""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True, nullable=True)  # 分享下载时为空
    username: Mapped[str] = mapped_column(String(50), default="", nullable=False)  # 冗余便于用户删除后仍可查
    action: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # upload / download / delete / share_download
    file_id: Mapped[int | None] = mapped_column(ForeignKey("files.id"), index=True, nullable=True)  # 文件删除后可为空保留记录
    file_name: Mapped[str] = mapped_column(String(255), default="", nullable=False)  # 原始文件名
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
