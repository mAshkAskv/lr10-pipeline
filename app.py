import os, secrets, html
from flask import Flask, request, redirect, make_response

app = Flask(__name__)
MODE = os.environ.get("MODE", "unsafe")  # unsafe|httponly|fixation|rotate|host|hostdomain
NAME = "__Host-sid" if MODE.startswith("host") else "sid"
SESSIONS = {}                             # sid -> логін (None = ще не увійшов)

def short(s):
    return (s or "-")[:8] + "…"

def put_cookie(r, sid):
    if MODE == "unsafe":
        r.set_cookie(NAME, sid)                                   # без прапорців
    elif MODE in ("httponly", "fixation", "rotate"):
        r.set_cookie(NAME, sid, httponly=True)
    elif MODE == "host":
        r.set_cookie(NAME, sid, secure=True, httponly=True, samesite="Lax", path="/")
    else:                                                         # hostdomain: порушуємо контракт
        r.headers.add("Set-Cookie", f"{NAME}={sid}; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=localhost")

@app.get("/")
def index():
    sid = request.cookies.get(NAME)
    new = sid not in SESSIONS
    if new:
        sid = secrets.token_urlsafe(32)
        SESSIONS[sid] = None
    r = make_response(f"<p>Режим: <b>{MODE}</b>. Ваш sid до входу: {short(sid)}</p>"
                      '<form method="post" action="/login">Логін: <input name="user" value="alice"> '
                      '<button>Увійти</button></form>')
    if new:
        put_cookie(r, sid)
    return r

@app.post("/login")
def login():
    old = request.cookies.get(NAME)
    if MODE in ("unsafe", "httponly", "fixation") and old in SESSIONS:
        sid = old                                  # той самий ідентифікатор
    else:
        SESSIONS.pop(old, None)
        sid = secrets.token_urlsafe(32)            # ротація: новий sid після входу
    SESSIONS[sid] = request.form["user"]
    print(f"[{MODE}] LOGIN {SESSIONS[sid]}: sid до входу {short(old)} -> після входу {short(sid)}", flush=True)
    r = make_response(redirect("/me"))
    put_cookie(r, sid)
    return r

@app.get("/me")
def me():
    sid = request.cookies.get(NAME)
    user = SESSIONS.get(sid)
    if not user:
        return f"401: сесію {short(sid)} не впізнано\n", 401
    return (f"<p>Ви увійшли як <b>{html.escape(user)}</b> (sid {short(sid)})</p>"
            '<form method="post" action="/logout"><button>Вийти</button></form>\n')

@app.post("/logout")
def logout():
    sid = request.cookies.get(NAME)
    SESSIONS.pop(sid, None)                        # знищити сесію на сервері
    print(f"[{MODE}] LOGOUT: sid {short(sid)} знищено на сервері", flush=True)
    r = make_response(redirect("/"))
    r.delete_cookie(NAME, path="/", secure=MODE.startswith("host"))   # і в браузері
    return r
