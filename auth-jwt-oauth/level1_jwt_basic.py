import os, time, logging, jwt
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
app = FastAPI(title="Level 1: JWT basic")
bearer = HTTPBearer(auto_error=False)

class Login(BaseModel):
    sub: str = Field(min_length=1, max_length=128)

def issue(sub: str) -> str:
    now = int(time.time())
    return jwt.encode({"sub": sub, "iat": now, "exp": now + ACCESS_MINUTES * 60, "type": "access"},
                     SECRET, algorithm=ALG)

def verify(tok: str) -> dict:
    try:
        claims = jwt.decode(tok, SECRET, algorithms=[ALG], options={"require": ["exp", "sub"]})
    except jwt.PyJWTError as e:
        log.info("token rejected: %s", e)
        raise HTTPException(status_code=401, detail="invalid or expired token")
    if claims.get("type") != "access":
        raise HTTPException(status_code=401, detail="wrong token type")
    return claims

@app.post("/token")
def token(body: Login):
    log.info("issue token for %s", body.sub)
    return {"access_token": issue(body.sub), "token_type": "bearer", "expires_in": ACCESS_MINUTES * 60}

@app.get("/me")
def me(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    if creds is None:
        raise HTTPException(status_code=401, detail="missing bearer token")
    return verify(creds.credentials)

if __name__ == "__main__":
    t = issue("alice")
    assert verify(t)["sub"] == "alice"
    print("level1 ok")
