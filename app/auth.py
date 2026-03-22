from typing import Optional

from itsdangerous import BadSignature, URLSafeSerializer
from sqlalchemy.orm import Session

from app.config import settings
from app.models import User


serializer = URLSafeSerializer(settings.secret_key, salt="session")


def make_session_token(user_id: int) -> str:
    return serializer.dumps({"uid": user_id})


def read_session_token(token: str) -> Optional[int]:
    try:
        data = serializer.loads(token)
        uid = int(data.get("uid"))
        return uid
    except (BadSignature, ValueError, TypeError):
        return None


def get_current_user(db: Session, token: Optional[str]) -> Optional[User]:
    if not token:
        return None
    uid = read_session_token(token)
    if not uid:
        return None
    return db.query(User).filter(User.id == uid).first()

