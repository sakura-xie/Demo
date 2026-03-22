"""审计日志：记录关键操作（上传/下载/删除/分享下载）及操作者、文件、源 IP。"""
from __future__ import annotations

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog, User


def get_client_ip(request: Request) -> str:
    """从请求中解析客户端 IP，支持代理后的 X-Forwarded-For。"""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client:
        return request.client.host or ""
    return ""


def log_audit(
    db: Session,
    request: Request,
    action: str,
    *,
    user: User | None = None,
    file_id: int | None = None,
    file_name: str = "",
) -> None:
    """
    写入一条审计日志。
    action: upload / download / delete / share_download
    """
    ip = get_client_ip(request)
    username = user.username if user else "(分享)"
    entry = AuditLog(
        user_id=user.id if user else None,
        username=username,
        action=action,
        file_id=file_id,
        file_name=file_name or "",
        ip_address=ip,
    )
    db.add(entry)
    db.commit()
