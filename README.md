# Secure Authentication API

FastAPI auth API with Argon2id hashing, bcrypt migration,
rate limiting, secure server-side sessions, audit logging,
and security headers.

## Run
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --host 127.0.0.1 --port 8000

## Endpoints
POST /register
POST /login
GET /me
POST /logout
