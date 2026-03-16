import os
import tempfile
import pytest

import database
from app import app
from database import init_db, get_connection
from werkzeug.security import generate_password_hash


@pytest.fixture
def client():
    db_fd, db_path = tempfile.mkstemp()
    database.DATABASE = db_path

    app.config["TESTING"] = True
    app.config["SECRET_KEY"] = "test-secret"

    with app.test_client() as client:
        with app.app_context():
            init_db()
        yield client

    os.close(db_fd)
    os.unlink(db_path)


def register_user(username="testuser", password="Test123!"):
    conn = get_connection()
    conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        (username, generate_password_hash(password), "user"),
    )
    conn.commit()
    conn.close()


def login(client, username, password):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


def test_register_success(client):
    response = client.post(
        "/register",
        data={
            "username": "newuser",
            "password": "Strong123!",
            "role": "user",
        },
        follow_redirects=True,
    )
    assert b"Registration successful" in response.data


def test_register_invalid_username(client):
    response = client.post(
        "/register",
        data={
            "username": "ab",
            "password": "Strong123!",
            "role": "user",
        },
        follow_redirects=True,
    )
    assert b"Username must be 3-20 characters" in response.data


def test_login_success(client):
    register_user()
    response = login(client, "testuser", "Test123!")
    assert b"Welcome, testuser" in response.data


def test_login_fail(client):
    register_user()
    response = login(client, "testuser", "WrongPass1!")
    assert b"Invalid username or password" in response.data


def test_protected_route_requires_login(client):
    response = client.get("/dashboard", follow_redirects=True)
    assert b"Please log in first" in response.data


def test_add_secret(client):
    register_user()
    login(client, "testuser", "Test123!")
    response = client.post(
        "/add-secret",
        data={"title": "Email", "secret": "mypassword123"},
        follow_redirects=True,
    )
    assert b"Secret added successfully" in response.data
    assert b"Email" in response.data


def test_admin_access_denied_for_user(client):
    register_user()
    login(client, "testuser", "Test123!")
    response = client.get("/admin", follow_redirects=True)
    assert b"Access denied" in response.data


def test_sql_injection_login_attempt(client):
    register_user()
    response = client.post(
        "/login",
        data={"username": "' OR '1'='1", "password": "anything"},
        follow_redirects=True,
    )
    assert b"Invalid username or password" in response.data