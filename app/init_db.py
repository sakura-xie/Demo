import os

from sqlalchemy.orm import Session

from app.config import settings
from app.db import Base, SessionLocal, engine
from app.models import User
from app.security import hash_password


def ensure_dirs():
    os.makedirs("./data", exist_ok=True)
    os.makedirs(settings.upload_root, exist_ok=True)


def create_default_admin(db: Session):
    admin = db.query(User).filter(User.username == "admin").first()
    if admin:
        return
    admin = User(
        username="admin",
        password_hash=hash_password("admin123"),
        is_admin=True,
        is_active=True,
    )
    db.add(admin)
    db.commit()


def main():
    ensure_dirs()
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        create_default_admin(db)
    finally:
        db.close()


if __name__ == "__main__":
    main()

