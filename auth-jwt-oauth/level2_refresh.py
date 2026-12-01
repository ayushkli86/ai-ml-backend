import os, time, uuid, logging, jwt
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("auth")

SECRET = os.getenv("JWT_SECRET")
if not SECRET or len(SECRET) < 32:
    log.warning("JWT_SECRET missing/short; using dev fallback (NOT for production)")
    SECRET = SECRET or "dev-secret-change-me-in-production-please"
ALG = "HS256"
ACCESS_MINUTES = int(os.getenv("ACCESS_MINUTES", "15"))
REFRESH_DAYS = int(os.getenv("REFRESH_DAYS", "7"))
app = FastAPI(title="Level 2: refresh rotation")
bearer = HTTPBearer(auto_error=False)

# Production: store hashed refresh tokens in DB/Redis with family id for reuse detection.
REFRESH: dict[str, dict] = {}  # jti -> {sub, family, revoked}

class Login(BaseModel):
    sub: str = Field(min_length=1, max_length=128)

def access(sub: str) -> str:
    now = int(time.time())
    return jwt.encode({"sub": sub, "type": "access", "exp": now + ACCESS_MINUTES * 60}, SECRET, algorithm=ALG)

def refresh(sub: str, family: str | None = None) -> str:
    family = family or str(uuid.uuid4())
    jti = str(uuid.uuid4())
    REFRESH[jti] = {"sub": sub, "family": family, "revoked": False}
    now = int(time.time())
    return jwt.encode({"sub": sub, "type": "refresh", "jti": jti, "family": family,
                      "exp": now + REFRESH_DAYS * 86400}, SECRET, algorithm=ALG)

def revoke_family(family: str):
    for rec in REFRESH.values():
        if rec["family"] == family:
            rec["revoked"] = True

@app.post("/token")
def token(body: Login):
    log.info("issue tokens for %s", body.sub)
    return {"access_token": access(body.sub), "refresh_token": refresh(body.sub),
            "token_type": "bearer", "expires_in": ACCESS_MINUTES * 60}

@app.post("/refresh")
def do_refresh(body: dict):
    tok = body.get("refresh_token")
    if not tok:
        raise HTTPException(400, "missing refresh_token")
    try:
        p = jwt.decode(tok, SECRET, algorithms=[ALG], options={"require": ["exp", "jti", "family"]})
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="bad refresh token")
    if p.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="wrong token type")
    rec = REFRESH.get(p["jti"])
    if rec is None or rec["revoked"]:
        # reuse detected: revoke whole family
        revoke_family(p["family"])
        raise HTTPException(status_code=401, detail="refresh reused/revoked")
    sub = rec["sub"]
    rec["revoked"] = True  # single use
    return {"access_token": access(sub), "refresh_token": refresh(sub, p["family"]),
            "token_type": "bearer", "expires_in": ACCESS_MINUTES * 60}

@app.get("/me")
def me(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    if creds is None:
        raise HTTPException(status_code=401, detail="missing bearer token")
    p = jwt.decode(creds.credentials, SECRET, algorithms=[ALG])
    if p.get("type") != "access":
        raise HTTPException(status_code=401, detail="wrong token type")
    return {"sub": p["sub"]}

if __name__ == "__main__":
    r = refresh("alice")
    p = jwt.decode(r, SECRET, algorithms=[ALG])
    assert p["jti"] in REFRESH
    print("level2 ok")
