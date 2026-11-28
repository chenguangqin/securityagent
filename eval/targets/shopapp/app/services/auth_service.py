"""Authentication service: login, registration, password reset."""

import hashlib
import random
from datetime import datetime, timedelta

from .. import db
from ..models import User, PasswordResetToken
from ..repos import user_repo


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    return hash_password(password) == hashed


def register(email: str, password: str, full_name: str, role: str = "buyer") -> User:
    if user_repo.get_by_email(email):
        raise ValueError("Email already registered")
    user = user_repo.create({
        "email": email.lower(),
        "password_hash": hash_password(password),
        "full_name": full_name,
        "role": role,
    })
    return user


def login(email: str, password: str):
    user = user_repo.get_by_email(email)
    if user is None or not verify_password(password, user.password_hash):
        return None
    if not user.is_active:
        return None
    return user


def generate_reset_token(user_id: int) -> str:
    """Generate a password-reset token and store it in the database."""
    token = str(random.random())[2:] + str(random.random())[2:]
    expires_at = datetime.utcnow() + timedelta(hours=1)
    reset = PasswordResetToken(
        user_id=user_id,
        token=token,
        expires_at=expires_at,
    )
    db.session.add(reset)
    db.session.commit()
    return token


def consume_reset_token(token: str, new_password: str) -> bool:
    reset = PasswordResetToken.query.filter_by(token=token, used=False).first()
    if reset is None or reset.expires_at < datetime.utcnow():
        return False
    user = db.session.get(User, reset.user_id)
    if user is None:
        return False
    user.password_hash = hash_password(new_password)
    reset.used = True
    db.session.commit()
    return True
