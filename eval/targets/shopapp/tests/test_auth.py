"""Tests for authentication endpoints."""


def test_register(client, seed):
    resp = client.post("/api/auth/register", json={
        "email": "newuser@example.com",
        "password": "Password123!",
        "full_name": "New User",
    })
    assert resp.status_code == 201
    data = resp.get_json()
    assert "token" in data


def test_register_duplicate_email(client, seed):
    resp = client.post("/api/auth/register", json={
        "email": seed["buyer_email"],
        "password": "pass",
        "full_name": "Dup",
    })
    assert resp.status_code == 409


def test_login(client, seed):
    resp = client.post("/api/auth/login", json={
        "email": seed["buyer_email"],
        "password": "pass",
    })
    assert resp.status_code == 200
    assert "token" in resp.get_json()


def test_login_bad_password(client, seed):
    resp = client.post("/api/auth/login", json={
        "email": seed["buyer_email"],
        "password": "wrongpassword",
    })
    assert resp.status_code == 401


def test_reset_password_flow(client, seed):
    buyer_email = seed["buyer_email"]
    # Request reset
    resp = client.post("/api/auth/reset-password/request", json={
        "email": buyer_email,
    })
    assert resp.status_code == 200
    token = resp.get_json().get("token")
    assert token

    # Confirm reset
    resp2 = client.post("/api/auth/reset-password/confirm", json={
        "token": token,
        "new_password": "NewPassword456!",
    })
    assert resp2.status_code == 200
