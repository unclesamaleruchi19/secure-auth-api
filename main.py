from fastapi import FastAPI, HTTPException, Response, Request, Cookie
from pydantic import BaseModel
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import secrets, hashlib, time, sqlite3, bcrypt

app = FastAPI()

@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    # Enable only on HTTPS production:
    # response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
DUMMY_HASH = ph.hash("dummy-password-for-timing")

def audit(username, ip, event):
    conn = db()
    conn.execute("INSERT INTO audit_logs (username, ip, event, timestamp) VALUES (?,?,?,?)",
                 (username, ip, event, int(time.time())))
    conn.commit(); conn.close()
sessions = {}
login_fails = {}

def db():
    conn = sqlite3.connect("auth.db")
    conn.row_factory = sqlite3.Row
    return conn

conn = db()
conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)")
conn.execute("CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT, expires_at INTEGER)")
conn.execute("CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY, username TEXT, ip TEXT, event TEXT, timestamp INTEGER)")
conn.commit(); conn.close()

class AuthRequest(BaseModel):
    username: str
    password: str

def verify(password, stored):
    if stored.startswith("$argon2id$"):
        try:
            ph.verify(stored, password)
            return True, ph.check_needs_rehash(stored)
        except VerifyMismatchError:
            return False, False
    if stored.startswith(("$2a$","$2b$","$2y$")):
        valid = bcrypt.checkpw(password.encode(), stored.encode())
        return valid, valid
    return False, False

@app.post("/register")
def register(data: AuthRequest):
    if len(data.password) < 12:
        raise HTTPException(400, "Password must be at least 12 characters")
    conn = db()
    try:
        conn.execute("INSERT INTO users (username, password_hash) VALUES (?,?)",
                     (data.username, ph.hash(data.password)))
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Username already exists")
    finally:
        conn.close()
    return {"message": "Registered successfully"}

@app.post("/login")
def login(data: AuthRequest, request: Request, response: Response):
    ip = request.client.host
    key = f"{ip}:{data.username.lower()}"
    now = time.time()
    count, first = login_fails.get(key, [0, now])
    if now - first > 900:
        count, first = 0, now
    if count >= 5:
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes")

    conn = db()
    user = conn.execute("SELECT * FROM users WHERE username=?", (data.username,)).fetchone()
    
    valid, needs_rehash = (False, False)
    if user:
        valid, needs_rehash = verify(data.password, user["password_hash"])
    else:
        try:
            ph.verify(DUMMY_HASH, data.password)
        except:
            pass

    if not valid:
        conn.close()
        login_fails[key] = [count + 1, first]
        audit(data.username, ip, "LOGIN_FAILED")
        raise HTTPException(401, "Invalid username or password")

    if needs_rehash:
        conn.execute("UPDATE users SET password_hash=? WHERE username=?",
                     (ph.hash(data.password), data.username))
        conn.commit()
        print(f"[MIGRATED] {data.username} upgraded to Argon2id")
    conn.close()

    audit(data.username, ip, "LOGIN_SUCCESS")
    login_fails.pop(key, None)
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    conn = db()
    conn.execute("INSERT INTO sessions VALUES (?,?,?)", (token_hash, data.username, int(time.time())+86400))
    conn.commit(); conn.close()
    response.set_cookie("session", token, httponly=True, secure=False, samesite="lax", max_age=86400)
    return {"message": f"Welcome {data.username}"}

@app.get("/me")
def me(session: str = Cookie(None)):
    if not session:
        raise HTTPException(401, "Not logged in")
    token_hash = hashlib.sha256(session.encode()).hexdigest()
    conn = db()
    row = conn.execute("SELECT * FROM sessions WHERE token_hash=?", (token_hash,)).fetchone()
    conn.close()
    if not row or row["expires_at"] < time.time():
        raise HTTPException(401, "Session expired")
    return {"username": row["username"]}

@app.post("/logout")
def logout(response: Response, session: str = Cookie(None)):
    if session:
        conn = db()
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(session.encode()).hexdigest(),))
        conn.commit(); conn.close()
    response.delete_cookie("session")
    return {"message": "Logged out"}
