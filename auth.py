from functools import wraps
from flask import session, redirect, url_for, flash


def login_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapper


def role_required(required_role):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(*args, **kwargs):
            if "user_role" not in session:
                flash("Unauthorized access.")
                return redirect(url_for("login"))

            if session.get("user_role") != required_role:
                flash("Access denied.")
                return redirect(url_for("dashboard"))

            return view_func(*args, **kwargs)
        return wrapper
    return decorator