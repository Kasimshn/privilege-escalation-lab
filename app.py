from flask import Flask, request, session, redirect, jsonify, render_template_string, render_template
import sqlite3
import os

app = Flask(__name__)
app.secret_key = "dev-secret-key"
DB = "app.db"


def init_db():
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user',
            bio TEXT DEFAULT ''
        )
    """)
    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect("/")
    return render_template("dashboard.html", my_id=session["user_id"])


# ---------- KAYIT ----------
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(force=True)
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
            (data["username"], data["password"], data.get("email", "")),
        )
        conn.commit()
        return jsonify({"status": "ok"}), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": "username already exists"}), 400
    finally:
        conn.close()


# ---------- GİRİŞ ----------
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ? AND password = ?",
        (data["username"], data["password"]),
    ).fetchone()
    conn.close()
    if user:
        session["user_id"] = user["id"]
        return jsonify({"status": "ok", "user_id": user["id"], "role": user["role"]})
    return jsonify({"error": "invalid credentials"}), 401


# ---------- PROFİL GÖRÜNTÜLEME (IDOR) ----------
@app.route("/api/users/<int:user_id>", methods=["GET"])
def get_profile(user_id):
    if "user_id" not in session:
        return jsonify({"error": "login required"}), 401

    conn = get_db()
    user = conn.execute("SELECT id, username, email, role, bio FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not user:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(user))


# ---------- PROFİL GÜNCELLEME (MASS ASSIGNMENT) ----------
@app.route("/api/users/<int:user_id>", methods=["PUT"])
def update_profile(user_id):
    if "user_id" not in session:
        return jsonify({"error": "login required"}), 401

    data = request.get_json(force=True)
    allowed_columns = {"username", "email", "role", "bio"}
    conn = get_db()

    for key, value in data.items():
        if key in allowed_columns:
            conn.execute(f"UPDATE users SET {key} = ? WHERE id = ?", (value, user_id))
    conn.commit()

    user = conn.execute("SELECT id, username, email, role, bio FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return jsonify(dict(user))


# ---------- YÖNETİCİ PANELİ (STORED XSS) ----------
ADMIN_TEMPLATE = """
<h1>Admin Panel</h1>
<table border="1">
<tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Bio</th></tr>
{% for u in users %}
<tr>
  <td>{{ u['id'] }}</td>
  <td>{{ u['username'] }}</td>
  <td>{{ u['email'] }}</td>
  <td>{{ u['role'] }}</td>
  <td>{{ u['bio']|safe }}</td>
</tr>
{% endfor %}
</table>
"""


@app.route("/admin")
def admin_panel():
    if "user_id" not in session:
        return jsonify({"error": "login required"}), 401
    conn = get_db()
    me = conn.execute("SELECT role FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if not me or me["role"] != "admin":
        conn.close()
        return jsonify({"error": "forbidden"}), 403
    users = conn.execute("SELECT id, username, email, role, bio FROM users").fetchall()
    conn.close()
    return render_template_string(ADMIN_TEMPLATE, users=users)


if __name__ == "__main__":
    if not os.path.exists(DB):
        init_db()
    else:
        init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
