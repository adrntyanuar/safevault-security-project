import re
import sqlite3
from flask import Flask, request, render_template_string, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

from database import init_db, get_connection
from auth import login_required, role_required

app = Flask(__name__)
app.secret_key = "super-secret-key-change-this"


def is_valid_username(username: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_]{3,20}", username))


def is_valid_password(password: str) -> bool:
    if len(password) < 8:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"[0-9]", password):
        return False
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=/\\[\];']", password):
        return False
    return True


def is_valid_title(title: str) -> bool:
    return 1 <= len(title.strip()) <= 100


def is_valid_secret(secret: str) -> bool:
    return 1 <= len(secret.strip()) <= 500


@app.route("/")
def home():
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        role = request.form.get("role", "user").strip()

        if not is_valid_username(username):
            flash("Username must be 3-20 characters and contain only letters, numbers, or underscore.")
            return redirect(url_for("register"))

        if not is_valid_password(password):
            flash("Password must be at least 8 characters and include uppercase, lowercase, number, and symbol.")
            return redirect(url_for("register"))

        if role not in ["admin", "user"]:
            flash("Invalid role.")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        try:
            conn = get_connection()
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, password_hash, role),
            )
            conn.commit()
            conn.close()
            flash("Registration successful. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already exists.")
            return redirect(url_for("register"))

    return render_template_string("""
        <h2>Register</h2>
        {% with messages = get_flashed_messages() %}
          {% if messages %}
            <ul>{% for message in messages %}<li>{{ message }}</li>{% endfor %}</ul>
          {% endif %}
        {% endwith %}
        <form method="post">
            <input name="username" placeholder="Username" required><br><br>
            <input name="password" type="password" placeholder="Password" required><br><br>
            <select name="role">
                <option value="user">user</option>
                <option value="admin">admin</option>
            </select><br><br>
            <button type="submit">Register</button>
        </form>
        <br>
        <a href="{{ url_for('login') }}">Go to login</a>
    """)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        conn = get_connection()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["user_role"] = user["role"]
            flash("Login successful.")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.")
        return redirect(url_for("login"))

    return render_template_string("""
        <h2>Login</h2>
        {% with messages = get_flashed_messages() %}
          {% if messages %}
            <ul>{% for message in messages %}<li>{{ message }}</li>{% endfor %}</ul>
          {% endif %}
        {% endwith %}
        <form method="post">
            <input name="username" placeholder="Username" required><br><br>
            <input name="password" type="password" placeholder="Password" required><br><br>
            <button type="submit">Login</button>
        </form>
        <br>
        <a href="{{ url_for('register') }}">Register</a>
    """)


@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_connection()
    entries = conn.execute(
        "SELECT * FROM vault_entries WHERE owner_id = ?",
        (session["user_id"],),
    ).fetchall()
    conn.close()

    return render_template_string("""
        <h2>Dashboard</h2>
        <p>Welcome, {{ session['username'] }} (Role: {{ session['user_role'] }})</p>

        {% with messages = get_flashed_messages() %}
          {% if messages %}
            <ul>{% for message in messages %}<li>{{ message }}</li>{% endfor %}</ul>
          {% endif %}
        {% endwith %}

        <a href="{{ url_for('add_secret') }}">Add Secret</a><br>
        {% if session['user_role'] == 'admin' %}
            <a href="{{ url_for('admin_panel') }}">Admin Panel</a><br>
        {% endif %}
        <a href="{{ url_for('logout') }}">Logout</a>

        <h3>Your Secrets</h3>
        <ul>
        {% for entry in entries %}
            <li><strong>{{ entry['title'] }}</strong>: {{ entry['secret'] }}</li>
        {% endfor %}
        </ul>
    """, entries=entries)


@app.route("/add-secret", methods=["GET", "POST"])
@login_required
def add_secret():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        secret = request.form.get("secret", "").strip()

        if not is_valid_title(title):
            flash("Title is required and must be less than 100 characters.")
            return redirect(url_for("add_secret"))

        if not is_valid_secret(secret):
            flash("Secret is required and must be less than 500 characters.")
            return redirect(url_for("add_secret"))

        conn = get_connection()
        conn.execute(
            "INSERT INTO vault_entries (owner_id, title, secret) VALUES (?, ?, ?)",
            (session["user_id"], title, secret),
        )
        conn.commit()
        conn.close()

        flash("Secret added successfully.")
        return redirect(url_for("dashboard"))

    return render_template_string("""
        <h2>Add Secret</h2>
        {% with messages = get_flashed_messages() %}
          {% if messages %}
            <ul>{% for message in messages %}<li>{{ message }}</li>{% endfor %}</ul>
          {% endif %}
        {% endwith %}
        <form method="post">
            <input name="title" placeholder="Title" required><br><br>
            <textarea name="secret" placeholder="Secret" required></textarea><br><br>
            <button type="submit">Save</button>
        </form>
        <br>
        <a href="{{ url_for('dashboard') }}">Back</a>
    """)


@app.route("/admin")
@login_required
@role_required("admin")
def admin_panel():
    conn = get_connection()
    users = conn.execute("SELECT id, username, role FROM users").fetchall()
    conn.close()

    return render_template_string("""
        <h2>Admin Panel</h2>
        <p>Only admin can access this page.</p>
        <ul>
        {% for user in users %}
            <li>{{ user['id'] }} - {{ user['username'] }} ({{ user['role'] }})</li>
        {% endfor %}
        </ul>
        <a href="{{ url_for('dashboard') }}">Back to Dashboard</a>
    """, users=users)


@app.route("/logout")
@login_required
def logout():
    session.clear()
    flash("Logged out successfully.")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)