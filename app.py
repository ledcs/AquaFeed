import os
import json
import uuid
import sqlite3
from datetime import datetime
from functools import wraps
from flask import (
    Flask, request, jsonify, render_template,
    redirect, url_for, session, send_from_directory, flash
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "aquafeed-chave-secreta-troque-em-producao")

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "aquafeed.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# ---------------- BANCO DE DADOS ----------------

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS feedings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            horario TEXT NOT NULL,
            data_str TEXT NOT NULL,
            nivel INTEGER NOT NULL,
            aviso TEXT DEFAULT '',
            proxima_alimentacao TEXT DEFAULT '',
            foto1 TEXT DEFAULT '',
            foto2 TEXT DEFAULT '',
            foto3 TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
    """)
    conn.commit()
    conn.close()


init_db()


# ---------------- AUXILIARES ----------------

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_image(file_storage, user_id):
    if not file_storage or not file_storage.filename:
        return ""
    if not allowed_file(file_storage.filename):
        return ""
    ext = file_storage.filename.rsplit(".", 1)[1].lower()
    unique_name = f"user_{user_id}_{uuid.uuid4().hex}.{ext}"
    file_storage.save(os.path.join(UPLOAD_FOLDER, unique_name))
    return unique_name


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def authenticate_device(req, json_data=None):
    """
    Aceita e-mail e senha enviados pelo dispositivo por:
    - JSON (campos 'email' e 'password' ou 'senha')
    - Form-data (campos 'email' e 'password' ou 'senha')
    - Headers HTTP ('X-Email' e 'X-Password')
    - HTTP Basic Auth
    """
    email = None
    password = None

    if req.authorization:
        email = req.authorization.username
        password = req.authorization.password

    if not email:
        email = req.headers.get("X-Email") or req.form.get("email")
        password = req.headers.get("X-Password") or req.form.get("password") or req.form.get("senha")

    if not email and isinstance(json_data, dict):
        email = json_data.get("email")
        password = json_data.get("password") or json_data.get("senha")

    if not email or not password:
        return None

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
    conn.close()

    if user and check_password_hash(user["password_hash"], password):
        return user
    return None


def parse_json_payload(req):
    """Lê JSON enviado diretamente no body, em campo de formulário ou como arquivo .json."""
    if req.is_json:
        return req.get_json(silent=True) or {}

    if "json" in req.files:
        try:
            return json.loads(req.files["json"].read().decode("utf-8"))
        except Exception:
            return {}

    if "dados" in req.files:
        try:
            return json.loads(req.files["dados"].read().decode("utf-8"))
        except Exception:
            return {}

    raw_str = req.form.get("json") or req.form.get("dados")
    if raw_str:
        try:
            return json.loads(raw_str)
        except Exception:
            return {}

    return {}


# ---------------- ROTAS WEB (USUÁRIO) ----------------

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["user_email"] = user["email"]
            return redirect(url_for("dashboard"))

        flash("E-mail ou senha inválidos.", "error")

    return render_template("login.html")


@app.route("/register", methods=["POST"])
def register():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not email or not password:
        flash("Preencha e-mail e senha para cadastrar.", "error")
        return redirect(url_for("login"))

    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        conn.close()
        flash("Este e-mail já está cadastrado.", "error")
        return redirect(url_for("login"))

    conn.execute(
        "INSERT INTO users (email, password_hash) VALUES (?, ?)",
        (email, generate_password_hash(password))
    )
    conn.commit()
    conn.close()

    flash("Conta criada com sucesso! Faça login.", "success")
    return redirect(url_for("login"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()
    rows = conn.execute(
        """
        SELECT * FROM feedings
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT 3
        """,
        (session["user_id"],)
    ).fetchall()
    conn.close()

    latest = rows[0] if rows else None
    # Inverte para exibir os 3 últimos em ordem cronológica (como no layout do PDF)
    history = list(reversed(rows))

    return render_template(
        "dashboard.html",
        user_email=session.get("user_email"),
        latest=latest,
        history=history
    )


@app.route("/uploads/<filename>")
@login_required
def uploaded_file(filename):
    # Garante que o usuário só acesse suas próprias imagens
    expected_prefix = f"user_{session['user_id']}_"
    if not filename.startswith(expected_prefix):
        return "Acesso negado", 403
    return send_from_directory(UPLOAD_FOLDER, filename)


# ---------------- ROTAS API (DISPOSITIVO EMBARCADO) ----------------

@app.route("/api/device/update", methods=["POST"])
def api_device_update():
    """
    Endpoint completo: recebe JSON (arquivo ou texto) + até 3 fotos no mesmo POST.
    """
    payload = parse_json_payload(request)
    user = authenticate_device(request, payload)
    if not user:
        return jsonify({"erro": "Credenciais inválidas"}), 401

    now = datetime.now()
    horario = str(payload.get("horario") or request.form.get("horario") or now.strftime("%H:%M"))
    data_str = str(payload.get("data") or request.form.get("data") or now.strftime("%d/%m"))
    nivel = int(payload.get("nivel") if payload.get("nivel") is not None else (request.form.get("nivel") or 0))
    aviso = str(payload.get("aviso") or request.form.get("aviso") or "")
    proxima = str(payload.get("proxima_alimentacao") or request.form.get("proxima_alimentacao") or "--:--")

    # Busca fotos enviadas como foto1, foto2, foto3 OU lista 'fotos'
    fotos_list = request.files.getlist("fotos")
    f1 = request.files.get("foto1") or (fotos_list[0] if len(fotos_list) > 0 else None)
    f2 = request.files.get("foto2") or (fotos_list[1] if len(fotos_list) > 1 else None)
    f3 = request.files.get("foto3") or (fotos_list[2] if len(fotos_list) > 2 else None)

    foto1_name = save_image(f1, user["id"])
    foto2_name = save_image(f2, user["id"])
    foto3_name = save_image(f3, user["id"])

    conn = get_db()
    cursor = conn.execute(
        """
        INSERT INTO feedings (user_id, horario, data_str, nivel, aviso, proxima_alimentacao, foto1, foto2, foto3)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (user["id"], horario, data_str, nivel, aviso, proxima, foto1_name, foto2_name, foto3_name)
    )
    conn.commit()
    feeding_id = cursor.lastrowid
    conn.close()

    return jsonify({
        "status": "ok",
        "mensagem": "Dados e fotos recebidos com sucesso",
        "feeding_id": feeding_id
    }), 201


@app.route("/api/device/dados", methods=["POST"])
def api_device_dados():
    """
    Endpoint separado para receber apenas o arquivo/corpo JSON.
    """
    payload = parse_json_payload(request)
    user = authenticate_device(request, payload)
    if not user:
        return jsonify({"erro": "Credenciais inválidas"}), 401

    now = datetime.now()
    horario = str(payload.get("horario") or now.strftime("%H:%M"))
    data_str = str(payload.get("data") or now.strftime("%d/%m"))
    nivel = int(payload.get("nivel") if payload.get("nivel") is not None else 0)
    aviso = str(payload.get("aviso") or "")
    proxima = str(payload.get("proxima_alimentacao") or "--:--")

    conn = get_db()
    cursor = conn.execute(
        """
        INSERT INTO feedings (user_id, horario, data_str, nivel, aviso, proxima_alimentacao)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user["id"], horario, data_str, nivel, aviso, proxima)
    )
    conn.commit()
    feeding_id = cursor.lastrowid
    conn.close()

    return jsonify({
        "status": "ok",
        "mensagem": "Dados JSON registrados",
        "feeding_id": feeding_id
    }), 201


@app.route("/api/device/fotos", methods=["POST"])
def api_device_fotos():
    """
    Endpoint separado para receber as fotos e vincular ao último registro de alimentação.
    Aceita 'foto1', 'foto2', 'foto3' ou envio individual com campo 'indice' (1, 2 ou 3) e 'foto'.
    """
    user = authenticate_device(request)
    if not user:
        return jsonify({"erro": "Credenciais inválidas"}), 401

    conn = get_db()
    latest = conn.execute(
        "SELECT * FROM feedings WHERE user_id = ? ORDER BY id DESC LIMIT 1",
        (user["id"],)
    ).fetchone()

    if not latest:
        now = datetime.now()
        cursor = conn.execute(
            "INSERT INTO feedings (user_id, horario, data_str, nivel) VALUES (?, ?, ?, ?)",
            (user["id"], now.strftime("%H:%M"), now.strftime("%d/%m"), 100)
        )
        conn.commit()
        latest_id = cursor.lastrowid
        foto1_curr, foto2_curr, foto3_curr = "", "", ""
    else:
        latest_id = latest["id"]
        foto1_curr = latest["foto1"]
        foto2_curr = latest["foto2"]
        foto3_curr = latest["foto3"]

    # Caso envie 1 foto por vez especificando indice=1, 2 ou 3
    if "foto" in request.files:
        idx = request.form.get("indice", "1")
        saved = save_image(request.files["foto"], user["id"])
        if idx == "1" and saved:
            foto1_curr = saved
        elif idx == "2" and saved:
            foto2_curr = saved
        elif idx == "3" and saved:
            foto3_curr = saved
    else:
        fotos_list = request.files.getlist("fotos")
        f1 = request.files.get("foto1") or (fotos_list[0] if len(fotos_list) > 0 else None)
        f2 = request.files.get("foto2") or (fotos_list[1] if len(fotos_list) > 1 else None)
        f3 = request.files.get("foto3") or (fotos_list[2] if len(fotos_list) > 2 else None)

        if f1:
            foto1_curr = save_image(f1, user["id"]) or foto1_curr
        if f2:
            foto2_curr = save_image(f2, user["id"]) or foto2_curr
        if f3:
            foto3_curr = save_image(f3, user["id"]) or foto3_curr

    conn.execute(
        "UPDATE feedings SET foto1 = ?, foto2 = ?, foto3 = ? WHERE id = ?",
        (foto1_curr, foto2_curr, foto3_curr, latest_id)
    )
    conn.commit()
    conn.close()

    return jsonify({"status": "ok", "mensagem": "Fotos atualizadas", "feeding_id": latest_id}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
