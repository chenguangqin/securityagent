"""Test fixtures: pre-built data for unit and integration tests."""

from ..app.services.auth_service import hash_password


def create_test_users(db):
    """Create a standard set of users for testing.

    Credentials here are only used in the test environment (TestingConfig).
    """
    from ..app.models import User
    users = [
        User(
            email="admin@test.example",
            password_hash=hash_password("Admin1234!"),
            full_name="Test Admin",
            role="admin",
        ),
        User(
            email="seller@test.example",
            password_hash=hash_password("Seller1234!"),
            full_name="Test Seller",
            role="seller",
        ),
        User(
            email="buyer@test.example",
            password_hash=hash_password("Buyer1234!"),
            full_name="Test Buyer",
            role="buyer",
        ),
        User(
            email="buyer2@test.example",
            password_hash=hash_password("Buyer1234!"),
            full_name="Second Buyer",
            role="buyer",
        ),
    ]
    for u in users:
        db.session.add(u)
    db.session.commit()
    return users
