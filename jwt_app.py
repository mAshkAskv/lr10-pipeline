import os, time
import jwt
from flask import Flask, request, jsonify, abort

app = Flask(__name__)
app.json.ensure_ascii = False
MODE = os.environ.get("MODE", "naive")      # naive | strict | fixed
KEY = "lab7-demo-secret-key-32-bytes-long!"  # навчальний ключ стенду

@app.post("/login")
def login():
    user = request.form.get("user", "alice")
    now = int(time.time())
    claims = {"sub": user, "role": "user", "iss": "lab7", "aud": "students",
              "iat": now, "exp": now + 30 * 60}
    return jsonify(token=jwt.encode(claims, KEY, algorithm="HS256"))

def check(tok):
    if MODE == "naive":
        # наївний: підпис не перевіряється, алгоритм і claims теж
        return jwt.decode(tok, KEY, options={"verify_signature": False})
    if MODE == "strict":
        # суворий: фіксований алгоритм, iss і aud
        return jwt.decode(tok, KEY, algorithms=["HS256"],
                          issuer="lab7", audience="students")
    # fixed: те саме + будь-яка помилка перевірки -> 401
    try:
        return jwt.decode(tok, KEY, algorithms=["HS256"],
                          issuer="lab7", audience="students")
    except jwt.InvalidTokenError as e:
        print(f"[{MODE}] 401: {type(e).__name__}: {e}", flush=True)
        abort(401)

@app.get("/api")
def api():
    tok = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    try:
        claims = check(tok)
    except jwt.InvalidTokenError as e:          # strict: помилку видно, але без 401
        print(f"[{MODE}] ВІДХИЛЕНО: {type(e).__name__}: {e}", flush=True)
        return jsonify(server=MODE, error=f"{type(e).__name__}: {e}"), 500
    print(f"[{MODE}] ПРИЙНЯТО: sub={claims.get('sub')} role={claims.get('role')}", flush=True)
    return jsonify(server=MODE, sub=claims.get("sub"), role=claims.get("role"),
                   admin_panel=claims.get("role") == "admin")

@app.errorhandler(401)
def unauthorized(e):
    return jsonify(server=MODE, error="401 Unauthorized"), 401

if __name__ == "__main__":
    port = {"naive": 5001, "strict": 5002, "fixed": 5003}[MODE]
    app.run(port=port)
