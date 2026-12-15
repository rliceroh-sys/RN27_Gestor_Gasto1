#!/usr/bin/env python3
"""RN27 Gestión de Gasto - servidor con base de datos SQLite.
Solo usa la librería estándar de Python (3.8+). No hay que instalar nada."""
import calendar, hashlib, hmac, json, mimetypes, os, re, secrets, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(BASE, "static")
DB = os.environ.get("RN27_DB", os.path.join(BASE, "gastos.db"))
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8000"))
SESSION_DAYS = 30
ITER = 200_000
FAILS = {}  # (ip, usuario) -> (intentos, bloqueado_hasta)

SCHEMA = """
create table if not exists users(username text primary key, name text not null, role text not null,
  salt text not null, hash text not null, created real not null);
create table if not exists sessions(token text primary key, username text not null, expires real not null);
create table if not exists items(id text primary key, type text not null, desc text not null, amount real not null,
  date text not null, cat text not null, uid text not null, paid integer not null default 0, ts integer not null);
create index if not exists items_date on items(date);
"""

def db():
    c = sqlite3.connect(DB, timeout=10)
    c.execute("pragma journal_mode=wal"); c.execute("pragma foreign_keys=on")
    return c

def init_db():
    with db() as c: c.executescript(SCHEMA)

def hash_pw(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), ITER).hex()
def new_pw(pw):
    salt = secrets.token_hex(16); return salt, hash_pw(pw, salt)
def check_pw(pw, salt, h): return hmac.compare_digest(hash_pw(pw, salt), h)

USER_RE = re.compile(r"^[a-z0-9_.-]{3,30}$"); DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$"); MONTH_RE = re.compile(r"^\d{4}-\d{2}$")

class Err(Exception):
    def __init__(s, msg, code=400): s.msg, s.code = msg, code

def need(cond, msg, code=400):
    if not cond: raise Err(msg, code)

class H(BaseHTTPRequestHandler):
    server_version = "RN27"
    def log_message(self, f, *a): pass

    # ---------- utilidades ----------
    def send_json(self, data, code=200):
        self._resp = (data, code)   # se envía después de confirmar la transacción

    def _flush(self):
        data, code = self._resp
        b = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b))); self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff"); self.end_headers(); self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        need(n <= 1_000_000, "Solicitud muy grande")
        if not n: return {}
        try: d = json.loads(self.rfile.read(n) or b"{}")
        except ValueError: raise Err("JSON inválido")
        need(isinstance(d, dict), "JSON inválido"); return d

    def auth(self, c):
        a = self.headers.get("Authorization", "")
        if a.startswith("Bearer "):
            r = c.execute("select u.username,u.name,u.role from sessions s join users u on u.username=s.username "
                          "where s.token=? and s.expires>?", (a[7:], time.time())).fetchone()
            if r: self.token = a[7:]; return {"username": r[0], "name": r[1], "role": r[2]}
        raise Err("Sesión vencida. Entra de nuevo.", 401)

    def start_session(self, c, username):
        t = secrets.token_urlsafe(32)
        c.execute("delete from sessions where expires<?", (time.time(),))
        c.execute("insert into sessions values(?,?,?)", (t, username, time.time() + SESSION_DAYS * 86400))
        return t

    # ---------- enrutador ----------
    def dispatch(self, method):
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            if method == "GET": return self.static(path)
            self.send_json({"error": "No encontrado"}, 404); return self._flush()
        self._resp = ({"error": "No encontrado"}, 404)
        try:
            c = db()
            try:
                with c:
                    self.api(c, method, path[5:].strip("/"))
            finally:
                c.close()
        except Err as e:
            self._resp = ({"error": e.msg}, e.code)
        except Exception as e:
            self._resp = ({"error": "Error interno del servidor"}, 500); print("ERROR:", repr(e))
        self._flush()

    do_GET = lambda s: s.dispatch("GET"); do_POST = lambda s: s.dispatch("POST")
    do_PUT = lambda s: s.dispatch("PUT"); do_PATCH = lambda s: s.dispatch("PATCH"); do_DELETE = lambda s: s.dispatch("DELETE")

    def static(self, path):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        f = os.path.realpath(os.path.join(STATIC, rel))
        if not f.startswith(os.path.realpath(STATIC) + os.sep) or not os.path.isfile(f):
            self.send_json({"error": "No encontrado"}, 404); return self._flush()
        b = open(f, "rb").read()
        self.send_response(200); self.send_header("Content-Type", (mimetypes.guess_type(f)[0] or "application/octet-stream") + "; charset=utf-8" if f.endswith((".html", ".svg")) else (mimetypes.guess_type(f)[0] or "application/octet-stream"))
        self.send_header("Content-Length", str(len(b))); self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-cache"); self.end_headers(); self.wfile.write(b)

    # ---------- API ----------
    def api(self, c, m, p):
        if (m, p) == ("GET", "status"):
            return self.send_json({"needSetup": c.execute("select count(*) from users").fetchone()[0] == 0})

        if (m, p) == ("POST", "setup"):
            need(c.execute("select count(*) from users").fetchone()[0] == 0, "La app ya fue configurada", 403)
            d = self.body(); return self.create_user(c, d, "admin", login=True)

        if (m, p) == ("POST", "login"):
            d = self.body(); u = str(d.get("username", "")).lower().strip(); key = (self.client_address[0], u)
            n, until = FAILS.get(key, (0, 0))
            need(time.time() >= until, "Demasiados intentos. Espera un minuto.", 429)
            r = c.execute("select salt,hash from users where username=?", (u,)).fetchone()
            ok = bool(r) and check_pw(str(d.get("password", "")), r[0], r[1])
            if not ok:
                n += 1; FAILS[key] = (n, time.time() + 60 if n >= 5 else 0)
                raise Err("Usuario o contraseña incorrectos. Si la olvidaste, pídele una nueva al administrador.", 401)
            FAILS.pop(key, None)
            return self.send_json({"token": self.start_session(c, u), "username": u})

        me = self.auth(c)

        if (m, p) == ("POST", "logout"):
            c.execute("delete from sessions where token=?", (self.token,)); return self.send_json({"ok": True})
        if (m, p) == ("GET", "me"): return self.send_json(me)
        if (m, p) == ("GET", "users"):
            rows = c.execute("select username,name,role from users order by created").fetchall()
            return self.send_json({"users": [{"username": a, "name": b, "role": r} for a, b, r in rows]})

        if (m, p) == ("POST", "me/password"):
            d = self.body(); r = c.execute("select salt,hash from users where username=?", (me["username"],)).fetchone()
            need(check_pw(str(d.get("current", "")), r[0], r[1]), "La contraseña actual no coincide.")
            self.set_password(c, me["username"], d.get("password"), keep=self.token); return self.send_json({"ok": True})

        if (m, p) == ("GET", "items"):
            rows = c.execute("select id,type,desc,amount,date,cat,uid,paid,ts from items order by date desc, ts desc").fetchall()
            k = ["id", "type", "desc", "amount", "date", "cat", "uid", "paid", "ts"]
            return self.send_json({"items": [dict(zip(k, r), paid=bool(r[7])) for r in rows]})

        if (m, p) == ("POST", "items"):
            d = self.body(); it = self.clean_item(d); i = secrets.token_hex(6)
            c.execute("insert into items values(?,?,?,?,?,?,?,0,?)", (i, it["type"], it["desc"], it["amount"], it["date"], it["cat"], me["username"], int(time.time() * 1000)))
            return self.send_json({"id": i}, 201)

        if (m, p) == ("POST", "items/copy-fixed"):
            d = self.body(); a, b = str(d.get("from", "")), str(d.get("to", ""))
            need(MONTH_RE.match(a) and MONTH_RE.match(b), "Mes inválido")
            y, mo = int(b[:4]), int(b[5:]); need(1 <= mo <= 12, "Mes inválido"); last = calendar.monthrange(y, mo)[1]; n = 0
            for r in c.execute("select desc,amount,date,cat,uid from items where type='fijo' and substr(date,1,7)=?", (a,)).fetchall():
                day = min(int(r[2][8:10]), last); nd = "%s-%02d" % (b, day)
                if c.execute("select 1 from items where type='fijo' and substr(date,1,7)=? and desc=? and amount=?", (b, r[0], r[1])).fetchone(): continue
                c.execute("insert into items values(?,?,?,?,?,?,?,0,?)", (secrets.token_hex(6), "fijo", r[0], r[1], nd, r[3], r[4], int(time.time() * 1000))); n += 1
            return self.send_json({"copied": n})

        mm = re.match(r"^items/([0-9a-f]{12})$", p)
        if mm:
            row = c.execute("select uid from items where id=?", (mm.group(1),)).fetchone(); need(row, "No existe", 404)
            if m == "PATCH":
                d = self.body(); need("paid" in d, "Falta 'paid'")
                c.execute("update items set paid=? where id=?", (1 if d["paid"] else 0, mm.group(1))); return self.send_json({"ok": True})
            if m == "DELETE":
                need(row[0] == me["username"] or me["role"] == "admin", "No puedes eliminar registros de otra persona.", 403)
                c.execute("delete from items where id=?", (mm.group(1),)); return self.send_json({"ok": True})

        # ----- solo administrador -----
        if p == "users" and m == "POST":
            need(me["role"] == "admin", "Solo el administrador.", 403)
            d = self.body(); return self.create_user(c, d, "admin" if d.get("role") == "admin" else "user")
        mm = re.match(r"^users/([a-z0-9_.-]{3,30})(/password)?$", p)
        if mm:
            need(me["role"] == "admin", "Solo el administrador.", 403); u = mm.group(1)
            need(c.execute("select 1 from users where username=?", (u,)).fetchone(), "Usuario no existe", 404)
            if mm.group(2) and m == "PUT":
                self.set_password(c, u, self.body().get("password"), keep=self.token if u == me["username"] else None); return self.send_json({"ok": True})
            if not mm.group(2) and m == "DELETE":
                need(u != me["username"], "No puedes eliminar tu propia cuenta.")
                c.execute("delete from sessions where username=?", (u,)); c.execute("delete from users where username=?", (u,)); return self.send_json({"ok": True})
        raise Err("No encontrado", 404)

    def set_password(self, c, u, pw, keep=None):
        need(isinstance(pw, str) and 6 <= len(pw) <= 100, "La contraseña debe tener mínimo 6 caracteres.")
        s, h = new_pw(pw); c.execute("update users set salt=?,hash=? where username=?", (s, h, u))
        c.execute("delete from sessions where username=? and token<>?", (u, keep or ""))

    def create_user(self, c, d, role, login=False):
        u = str(d.get("username", "")).lower().strip(); name = str(d.get("name", "")).strip(); pw = d.get("password")
        need(USER_RE.match(u), "Usuario: 3 a 30 letras, números, punto, guion o guion bajo.")
        need(1 <= len(name) <= 60, "Escribe el nombre."); need(isinstance(pw, str) and 6 <= len(pw) <= 100, "La contraseña debe tener mínimo 6 caracteres.")
        need(not c.execute("select 1 from users where username=?", (u,)).fetchone(), "Ese usuario ya existe.")
        s, h = new_pw(pw); c.execute("insert into users values(?,?,?,?,?,?)", (u, name, role, s, h, time.time()))
        out = {"username": u}
        if login: out["token"] = self.start_session(c, u)
        return self.send_json(out, 201)

    def clean_item(self, d):
        t = d.get("type"); need(t in ("fijo", "diario", "ahorro"), "Tipo inválido")
        try: amt = float(d.get("amount"))
        except (TypeError, ValueError): raise Err("Valor inválido")
        need(0 < amt < 1e12, "Valor inválido"); desc = str(d.get("desc", "")).strip(); cat = str(d.get("cat", "Otro")).strip()
        need(1 <= len(desc) <= 120, "Descripción inválida"); need(1 <= len(cat) <= 40, "Categoría inválida")
        dt = str(d.get("date", "")); need(DATE_RE.match(dt), "Fecha inválida")
        return {"type": t, "desc": desc, "amount": amt, "date": dt, "cat": cat}

if __name__ == "__main__":
    init_db()
    print("RN27 Gestión de Gasto corriendo en http://localhost:%d  (Ctrl+C para detener)" % PORT)
    print("Base de datos:", DB)
    try: ThreadingHTTPServer((HOST, PORT), H).serve_forever()
    except KeyboardInterrupt: print("\nServidor detenido.")
