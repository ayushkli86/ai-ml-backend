import os, time, logging, jwt, secrets
from fastapi import FastAPI, HTTPException, Form

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("oauth")

SECRET = os.getenv("JWT_SECRET")
if not SECRET or len(SECRET) < 32:
    log.warning("JWT_SECRET missing/short; using dev fallback (NOT for production)")
    SECRET = SECRET or "dev-secret-change-me-in-production-please"
ALG = "HS256"
# Production: store clients in DB, hash secrets with bcrypt/argon2.
CLIENTS = {
    "demo-client": {"secret": "demo-secret", "scopes": {"read", "write"}},
}
app = FastAPI(title="Level 3: OAuth2 client credentials")

@app.post("/oauth/token")
def token(grant_type: str = Form(...), client_id: str = Form(...),
          client_secret: str = Form(...), scope: str = Form("")):
    if grant_type != "client_credentials":
        raise HTTPException(status_code=400, detail="unsupported_grant_type")
    client = CLIENTS.get(client_id)
    if client is None or not secrets.compare_digest(client["secret"], client_secret):
        raise HTTPException(status_code=401, detail="invalid_client")
    requested = set(scope.split()) if scope else set()
    if not requested.issubset(client["scopes"]):
        raise HTTPException(status_code=400, detail="invalid_scope")
    now = int(time.time())
    tok = jwt.encode({"sub": client_id, "scope": " ".join(sorted(requested)), "exp": now + 3600},
                     SECRET, algorithm=ALG)
    log.info("issued client token for %s scopes=%s", client_id, scope)
    return {"access_token": tok, "token_type": "bearer", "expires_in": 3600, "scope": " ".join(sorted(requested))}

if __name__ == "__main__":
    print("level3 ok")
