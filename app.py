"""Amigo Secreto: add friends, run the draw, email each person their match via Gmail API.

State lives in a SQLite file that is synced to a GCS bucket (downloaded at startup,
uploaded after every write). Run with a single Cloud Run instance so there is one writer.
"""
import base64
import json
import os
import random
import re
import secrets
import sqlite3
import threading
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate, make_msgid
from functools import wraps

from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BUCKET = os.environ.get("DB_BUCKET", "")
DB_OBJECT = os.environ.get("DB_OBJECT", "amigosecreto.db")
DB_PATH = os.environ.get("DB_PATH", "/tmp/amigosecreto.db")
# GCP project holding the secrets below. Empty = keep them in memory (local dev).
SECRETS_PROJECT = os.environ.get("SECRETS_PROJECT", "")
ADMIN_SECRET = "amigosecreto-admin-password"     # password hash
GMAIL_CLIENT_SECRET = "amigosecreto-gmail-client"  # {"client_id", "client_secret"}
GMAIL_TOKEN_SECRET = "amigosecreto-gmail-token"    # {"refresh_token", "email"}

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_SCOPES = "openid email https://www.googleapis.com/auth/gmail.send"

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

app = Flask(__name__)
# Cloud Run terminates TLS; trust its X-Forwarded-* so external URLs are https.
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=bool(os.environ.get("K_SERVICE")))

write_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    budget TEXT,
    event_date TEXT,
    drawn_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS participants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    assigned_to INTEGER REFERENCES participants(id),
    email_sent INTEGER NOT NULL DEFAULT 0,
    UNIQUE(group_id, email)
);
"""


# ---------- storage ----------

def _blob():
    from google.cloud import storage
    return storage.Client().bucket(BUCKET).blob(DB_OBJECT)


def download_db():
    if not BUCKET:
        return
    blob = _blob()
    if blob.exists():
        blob.download_to_filename(DB_PATH)
        app.logger.info("DB downloaded from gs://%s/%s", BUCKET, DB_OBJECT)


def upload_db():
    if not BUCKET:
        return
    # Snapshot via the backup API so we never upload a half-written file.
    snap = DB_PATH + ".snap"
    src = sqlite3.connect(DB_PATH)
    dst = sqlite3.connect(snap)
    with dst:
        src.backup(dst)
    src.close()
    dst.close()
    _blob().upload_from_filename(snap, content_type="application/x-sqlite3")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    download_db()
    conn = connect()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()
    if BUCKET and not _blob().exists():
        upload_db()


def db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def write(fn):
    """Run a DB mutation under the lock, commit, and push the file to GCS."""
    with write_lock:
        conn = db()
        result = fn(conn)
        conn.commit()
        upload_db()
        return result


# ---------- secrets ----------

_secret_cache = {}


def _sm_client():
    from google.cloud import secretmanager
    return secretmanager.SecretManagerServiceClient()


def read_secret(name):
    """Latest value of a secret, cached in memory. None if it has no versions yet."""
    if name not in _secret_cache and SECRETS_PROJECT:
        from google.api_core.exceptions import FailedPrecondition, NotFound
        try:
            resp = _sm_client().access_secret_version(
                name=f"projects/{SECRETS_PROJECT}/secrets/{name}/versions/latest")
            _secret_cache[name] = resp.payload.data.decode() or None
        except (NotFound, FailedPrecondition):  # no (enabled) versions yet
            pass
    return _secret_cache.get(name)


def write_secret(name, value):
    if SECRETS_PROJECT:
        _sm_client().add_secret_version(
            parent=f"projects/{SECRETS_PROJECT}/secrets/{name}",
            payload={"data": value.encode()})
    _secret_cache[name] = value


def read_json_secret(name):
    raw = read_secret(name)
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


# ---------- auth ----------

def admin_hash():
    return read_secret(ADMIN_SECRET)


def set_admin_hash(pw_hash):
    """Store the hash once. Returns False if someone already set it."""
    with write_lock:
        if admin_hash() is not None:
            return False
        write_secret(ADMIN_SECRET, pw_hash)
        return True


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("ok"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def _safe_next():
    nxt = request.args.get("next", "/")
    return nxt if nxt.startswith("/") and not nxt.startswith("//") else "/"


@app.route("/login", methods=["GET", "POST"])
def login():
    current = admin_hash()
    if request.method == "POST":
        password = request.form.get("password", "")
        if current is None:
            # First visitor sets the admin password.
            if len(password) < 6:
                flash("La contraseña debe tener al menos 6 caracteres", "error")
            elif password != request.form.get("confirm", ""):
                flash("Las contraseñas no coinciden", "error")
            else:
                if set_admin_hash(generate_password_hash(password)):
                    session["ok"] = True
                    session.permanent = True
                    flash("Contraseña de administrador creada", "ok")
                    return redirect(_safe_next())
                flash("Alguien acaba de crear la contraseña; ingrésala para entrar", "error")
            return redirect(url_for("login", next=_safe_next()))
        if check_password_hash(current, password):
            session["ok"] = True
            session.permanent = True
            return redirect(_safe_next())
        flash("Contraseña incorrecta", "error")
    return render_template("login.html", setup=current is None)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- gmail ----------

def gmail_client():
    return read_json_secret(GMAIL_CLIENT_SECRET)


def gmail_token():
    return read_json_secret(GMAIL_TOKEN_SECRET)


def gmail_configured():
    c, t = gmail_client(), gmail_token()
    return bool(c.get("client_id") and c.get("client_secret") and t.get("refresh_token"))


def gmail_service():
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build
    c, t = gmail_client(), gmail_token()
    creds = Credentials(
        token=None,
        refresh_token=t["refresh_token"],
        client_id=c["client_id"],
        client_secret=c["client_secret"],
        token_uri=GOOGLE_TOKEN_URL,
    )
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def redirect_uri():
    return url_for("oauth_callback", _external=True)


@app.route("/settings")
@login_required
def settings():
    c = gmail_client()
    return render_template("settings.html", client=c, token=gmail_token(),
                           gmail_ok=gmail_configured(), redirect_uri=redirect_uri())


@app.route("/settings/gmail/client", methods=["POST"])
@login_required
def save_gmail_client():
    client_id = request.form.get("client_id", "").strip()
    client_secret = request.form.get("client_secret", "").strip()
    if not client_id.endswith(".apps.googleusercontent.com") or not client_secret:
        flash("Revisa el Client ID (termina en .apps.googleusercontent.com) y el Client secret", "error")
        return redirect(url_for("settings"))
    old = gmail_client()
    write_secret(GMAIL_CLIENT_SECRET, json.dumps({"client_id": client_id, "client_secret": client_secret}))
    if old.get("client_id") != client_id and gmail_token().get("refresh_token"):
        # A token is bound to the client that issued it.
        write_secret(GMAIL_TOKEN_SECRET, json.dumps({}))
    flash("Credenciales OAuth guardadas. Ahora conecta la cuenta de Gmail.", "ok")
    return redirect(url_for("settings"))


@app.route("/settings/gmail/connect", methods=["POST"])
@login_required
def gmail_connect():
    c = gmail_client()
    if not c.get("client_id"):
        flash("Primero guarda el Client ID y el Client secret", "error")
        return redirect(url_for("settings"))
    state = secrets.token_urlsafe(24)
    session["oauth_state"] = state
    from urllib.parse import urlencode
    params = urlencode({
        "client_id": c["client_id"],
        "redirect_uri": redirect_uri(),
        "response_type": "code",
        "scope": GMAIL_SCOPES,
        "access_type": "offline",
        "prompt": "consent",  # always return a refresh token
        "include_granted_scopes": "true",
        "state": state,
    })
    return redirect(f"{GOOGLE_AUTH_URL}?{params}")


@app.route("/oauth2callback")
@login_required
def oauth_callback():
    expected = session.pop("oauth_state", None)
    if not expected or request.args.get("state") != expected:
        flash("La respuesta de Google no coincide con esta sesión; inténtalo de nuevo", "error")
        return redirect(url_for("settings"))
    if request.args.get("error"):
        flash(f"Google rechazó la autorización: {request.args['error']}", "error")
        return redirect(url_for("settings"))

    import requests
    c = gmail_client()
    resp = requests.post(GOOGLE_TOKEN_URL, timeout=15, data={
        "code": request.args.get("code", ""),
        "client_id": c.get("client_id", ""),
        "client_secret": c.get("client_secret", ""),
        "redirect_uri": redirect_uri(),
        "grant_type": "authorization_code",
    })
    data = resp.json()
    if resp.status_code != 200 or "refresh_token" not in data:
        flash(f"No se pudo obtener el token: {data.get('error_description') or data.get('error') or resp.text}", "error")
        return redirect(url_for("settings"))
    if "gmail.send" not in data.get("scope", ""):
        flash("No diste permiso para enviar correos; vuelve a conectar y marca esa casilla", "error")
        return redirect(url_for("settings"))

    email = ""
    if data.get("id_token"):
        # Came straight from Google's token endpoint over TLS, so reading the payload is enough.
        payload = data["id_token"].split(".")[1]
        email = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("email", "")
    write_secret(GMAIL_TOKEN_SECRET, json.dumps({"refresh_token": data["refresh_token"], "email": email}))
    flash(f"Gmail conectado{' como ' + email if email else ''} ✉️", "ok")
    return redirect(url_for("settings"))


@app.route("/settings/gmail/disconnect", methods=["POST"])
@login_required
def gmail_disconnect():
    write_secret(GMAIL_TOKEN_SECRET, json.dumps({}))
    flash("Gmail desconectado", "ok")
    return redirect(url_for("settings"))


@app.route("/settings/gmail/test", methods=["POST"])
@login_required
def gmail_test():
    to = gmail_token().get("email")
    if not gmail_configured() or not to:
        flash("Gmail no está conectado", "error")
        return redirect(url_for("settings"))
    try:
        msg = MIMEText("Si lees esto, el envío de correos del Amigo Secreto funciona. 🎁", "plain", "utf-8")
        msg["To"] = to
        msg["Subject"] = "🎁 Prueba de Amigo Secreto"
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode()
        gmail_service().users().messages().send(userId="me", body={"raw": raw}).execute()
        flash(f"Correo de prueba enviado a {to}", "ok")
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("test send failed")
        flash(f"Falló el envío de prueba: {exc}", "error")
    return redirect(url_for("settings"))


def send_assignment(service, group, giver, receiver):
    # Spam-friendly shape: plain-text + HTML alternatives, real From/Reply-To,
    # Date and Message-ID, a personal subject without emoji, and a footer saying
    # why the person got this email.
    sender = gmail_token().get("email", "")
    ctx = dict(group=group, giver=giver, receiver=receiver, sender=sender)
    msg = MIMEMultipart("alternative")
    msg.attach(MIMEText(render_template("email.txt", **ctx), "plain", "utf-8"))
    msg.attach(MIMEText(render_template("email.html", **ctx), "html", "utf-8"))
    msg["To"] = formataddr((giver["name"], giver["email"]))
    if sender:
        msg["From"] = formataddr(("Amigo Secreto", sender))
        msg["Reply-To"] = sender
    msg["Subject"] = f"{giver['name']}, ya tienes tu amigo secreto para {group['name']}"
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[-1] if sender else None)
    raw = base64.urlsafe_b64encode(msg.as_bytes()).decode()
    service.users().messages().send(userId="me", body={"raw": raw}).execute()


def send_emails(group_id, only_unsent=False, pids=None):
    """Send each giver their match (optionally only to participant ids in pids).
    Returns (sent names, failed list)."""
    if not gmail_configured():
        return [], ["Gmail no está configurado todavía"]
    group = db().execute("SELECT * FROM groups WHERE id=?", (group_id,)).fetchone()
    rows = db().execute(
        """SELECT p.*, r.name AS r_name, r.email AS r_email FROM participants p
           JOIN participants r ON r.id = p.assigned_to WHERE p.group_id=?""",
        (group_id,),
    ).fetchall()
    service = gmail_service()
    sent, failed = [], []
    for row in rows:
        if only_unsent and row["email_sent"]:
            continue
        if pids is not None and row["id"] not in pids:
            continue
        try:
            send_assignment(service, group, row, {"name": row["r_name"], "email": row["r_email"]})
            write(lambda c, pid=row["id"]: c.execute(
                "UPDATE participants SET email_sent=1 WHERE id=?", (pid,)))
            sent.append(row["name"])
        except Exception as exc:  # noqa: BLE001 - surface any send error to the organizer
            app.logger.exception("send failed for %s", row["email"])
            failed.append(f"{row['email']}: {exc}")
    return sent, failed


# ---------- views ----------

def get_group(group_id):
    group = db().execute("SELECT * FROM groups WHERE id=?", (group_id,)).fetchone()
    if group is None:
        flash("Ese sorteo no existe", "error")
    return group


@app.route("/")
@login_required
def index():
    groups = db().execute(
        """SELECT g.*, COUNT(p.id) AS n FROM groups g
           LEFT JOIN participants p ON p.group_id = g.id
           GROUP BY g.id ORDER BY g.id DESC"""
    ).fetchall()
    return render_template("index.html", groups=groups, gmail_ok=gmail_configured())


@app.route("/groups", methods=["POST"])
@login_required
def create_group():
    name = request.form.get("name", "").strip()
    if not name:
        flash("Ponle un nombre al sorteo", "error")
        return redirect(url_for("index"))
    budget = request.form.get("budget", "").strip() or None
    event_date = request.form.get("event_date", "").strip() or None
    gid = write(lambda c: c.execute(
        "INSERT INTO groups (name, budget, event_date) VALUES (?,?,?)",
        (name, budget, event_date)).lastrowid)
    return redirect(url_for("group", group_id=gid))


@app.route("/g/<int:group_id>")
@login_required
def group(group_id):
    grp = get_group(group_id)
    if grp is None:
        return redirect(url_for("index"))
    people = db().execute(
        """SELECT p.*, r.name AS r_name FROM participants p
           LEFT JOIN participants r ON r.id = p.assigned_to
           WHERE p.group_id=? ORDER BY p.name COLLATE NOCASE""",
        (group_id,),
    ).fetchall()
    return render_template("group.html", group=grp, people=people, gmail_ok=gmail_configured())


@app.route("/g/<int:group_id>/participants", methods=["POST"])
@login_required
def add_participant(group_id):
    grp = get_group(group_id)
    if grp is None:
        return redirect(url_for("index"))
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    if not name or not EMAIL_RE.match(email):
        flash("Necesito un nombre y un email válido", "error")
    else:
        try:
            write(lambda c: c.execute(
                "INSERT INTO participants (group_id, name, email) VALUES (?,?,?)",
                (group_id, name, email)))
            if grp["drawn_at"]:
                flash("Agregaste a alguien después del sorteo: vuelve a sortear para incluirlo", "warn")
        except sqlite3.IntegrityError:
            flash(f"{email} ya está en este sorteo", "error")
    return redirect(url_for("group", group_id=group_id))


@app.route("/g/<int:group_id>/participants/<int:pid>/edit", methods=["GET", "POST"])
@login_required
def edit_participant(group_id, pid):
    """Change a participant's name or email. The draw is kept as is."""
    grp = get_group(group_id)
    if grp is None:
        return redirect(url_for("index"))
    person = db().execute(
        "SELECT * FROM participants WHERE id=? AND group_id=?", (pid, group_id)).fetchone()
    if person is None:
        flash("Esa persona no está en este sorteo", "error")
        return redirect(url_for("group", group_id=group_id))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        if not name or not EMAIL_RE.match(email):
            flash("Necesito un nombre y un email válido", "error")
            return render_template("edit_participant.html", group=grp, person=person,
                                   name=name, email=email, gmail_ok=gmail_configured())
        email_changed = email != person["email"]
        try:
            # A new address has not received the email yet, so mark it as pending.
            write(lambda c: c.execute(
                "UPDATE participants SET name=?, email=?, email_sent=CASE WHEN ? THEN 0 ELSE email_sent END "
                "WHERE id=? AND group_id=?",
                (name, email, email_changed, pid, group_id)))
        except sqlite3.IntegrityError:
            flash(f"{email} ya está en este sorteo", "error")
            return render_template("edit_participant.html", group=grp, person=person,
                                   name=name, email=email, gmail_ok=gmail_configured())

        if grp["drawn_at"] and request.form.get("send") == "1":
            sent, failed = send_emails(group_id, pids={pid})
            if sent:
                flash(f"Datos de {name} actualizados y correo enviado a {email} ✉️", "ok")
            for f in failed:
                flash(f"Datos guardados, pero no se pudo enviar → {f}", "error")
        elif grp["drawn_at"] and email_changed:
            flash(f"Correo de {name} actualizado. Está pendiente de envío.", "ok")
        else:
            flash(f"Datos de {name} actualizados", "ok")
        return redirect(url_for("group", group_id=group_id))

    return render_template("edit_participant.html", group=grp, person=person,
                           name=person["name"], email=person["email"], gmail_ok=gmail_configured())


@app.route("/g/<int:group_id>/participants/<int:pid>/delete", methods=["POST"])
@login_required
def delete_participant(group_id, pid):
    def do(c):
        # Removing someone invalidates the draw.
        c.execute("UPDATE participants SET assigned_to=NULL, email_sent=0 WHERE group_id=?", (group_id,))
        c.execute("UPDATE groups SET drawn_at=NULL WHERE id=?", (group_id,))
        c.execute("DELETE FROM participants WHERE id=? AND group_id=?", (pid, group_id))
    write(do)
    return redirect(url_for("group", group_id=group_id))


@app.route("/g/<int:group_id>/delete", methods=["POST"])
@login_required
def delete_group(group_id):
    write(lambda c: c.execute("DELETE FROM groups WHERE id=?", (group_id,)))
    flash("Sorteo eliminado", "ok")
    return redirect(url_for("index"))


@app.route("/g/<int:group_id>/draw", methods=["POST"])
@login_required
def draw(group_id):
    grp = get_group(group_id)
    if grp is None:
        return redirect(url_for("index"))
    ids = [r["id"] for r in db().execute(
        "SELECT id FROM participants WHERE group_id=?", (group_id,))]
    if len(ids) < 3:
        flash("Se necesitan al menos 3 personas para sortear", "error")
        return redirect(url_for("group", group_id=group_id))

    # Shuffle into one big cycle: each person gives to the next. Nobody gets themself,
    # and there are no closed pairs (A→B, B→A).
    random.SystemRandom().shuffle(ids)
    pairs = [(ids[i], ids[(i + 1) % len(ids)]) for i in range(len(ids))]

    def do(c):
        for giver, receiver in pairs:
            c.execute("UPDATE participants SET assigned_to=?, email_sent=0 WHERE id=?", (receiver, giver))
        c.execute("UPDATE groups SET drawn_at=datetime('now') WHERE id=?", (group_id,))
    write(do)

    if request.form.get("send") == "1":
        sent, failed = send_emails(group_id)
        _report(sent, failed)
    else:
        flash("¡Sorteo listo! Aún no se enviaron correos.", "ok")
    return redirect(url_for("group", group_id=group_id))


@app.route("/g/<int:group_id>/send", methods=["POST"])
@login_required
def resend(group_id):
    only_unsent = request.form.get("only_unsent") == "1"
    pids = None
    if request.form.get("selected") == "1":
        pids = {int(x) for x in request.form.getlist("pids") if x.isdigit()}
        if not pids:
            flash("Marca al menos a una persona para reenviarle el correo", "error")
            return redirect(url_for("group", group_id=group_id))
    sent, failed = send_emails(group_id, only_unsent=only_unsent, pids=pids)
    if pids is not None and sent:
        # Only the givers' names: never reveal who they got.
        flash(f"Correo reenviado a: {', '.join(sent)} ✉️", "ok")
        sent = []
    _report(sent, failed)
    return redirect(url_for("group", group_id=group_id))


def _report(sent, failed):
    if sent:
        flash(f"{len(sent)} correo(s) enviado(s) ✉️", "ok")
    for f in failed:
        flash(f"No se pudo enviar → {f}", "error")


@app.route("/health")
def health():
    return "ok"


init_db()

if __name__ == "__main__":
    app.run(debug=True, port=int(os.environ.get("PORT", 8080)))
