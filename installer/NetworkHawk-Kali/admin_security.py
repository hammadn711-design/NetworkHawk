import bcrypt
from database import get_connection


def admin_exists():
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id FROM admins LIMIT 1"
        ).fetchone()
    return row is not None


def create_admin(username, password):
    username = username.strip()

    if len(username) < 3:
        return False, "Username must contain at least 3 characters."

    if len(password) < 12:
        return False, "Password must contain at least 12 characters."

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=12)
    )

    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                (username, password_hash)
            )
        return True, "Administrator account created successfully."

    except Exception:
        return False, "Could not create account. Username may already exist."


def authenticate_admin(username, password):
    username = username.strip()

    with get_connection() as conn:
        admin = conn.execute(
            "SELECT id, username, password_hash FROM admins WHERE username = ?",
            (username,)
        ).fetchone()

    if not admin:
        return None

    try:
        valid = bcrypt.checkpw(
            password.encode("utf-8"),
            admin["password_hash"]
        )
    except (ValueError, TypeError):
        return None

    if valid:
        return {"id": admin["id"], "username": admin["username"]}

    return None


def log_admin_action(username, action, details=""):
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO audit_logs (username, action, details)
               VALUES (?, ?, ?)""",
            (username, action, details)
        )
