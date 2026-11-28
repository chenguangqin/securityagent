"""User data access layer."""

from .. import db
from ..models import User


def get_by_id(user_id: int):
    return db.session.get(User, user_id)


def get_by_email(email: str):
    return User.query.filter_by(email=email.lower()).first()


def create(data: dict) -> User:
    user = User(**data)
    db.session.add(user)
    db.session.commit()
    return user


def update(user: User, data: dict) -> User:
    for key, value in data.items():
        if hasattr(user, key):
            setattr(user, key, value)
    db.session.commit()
    return user


def list_all(page: int = 1, per_page: int = 50):
    return User.query.paginate(page=page, per_page=per_page, error_out=False)
