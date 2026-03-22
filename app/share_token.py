"""分享链接带签名 Token：将 share_id + 过期时间 编码为不可伪造的 URL 参数。"""
from datetime import datetime
from typing import Optional

from itsdangerous import BadSignature, URLSafeSerializer

from app.config import settings

_serializer = URLSafeSerializer(settings.secret_key, salt="share")


def make_share_token(share_id: int, expires_at: datetime) -> str:
    """生成带签名的分享 Token（链接中使用）。"""
    return _serializer.dumps({"sid": share_id, "exp": expires_at.timestamp()})


def read_share_token(token: str) -> Optional[int]:
    """
    解析并校验分享 Token，返回 share_id。
    校验签名与过期时间（exp 在 payload 内），无效或过期返回 None。
    """
    try:
        data = _serializer.loads(token)
    except BadSignature:
        return None
    try:
        sid = int(data.get("sid"))
        exp = data.get("exp")
        if sid is None or exp is None:
            return None
        if datetime.utcnow().timestamp() > exp:
            return None
        return sid
    except (TypeError, ValueError):
        return None
