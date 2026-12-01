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
app = FastAPI(title="Level 4: scopes/RBAC")
bearer = HTTPBearer(auto_error=False)

# Production: users/roles in DB; scopes derived from roles.
USERS = {"alice": ["read"], "admin": ["read", "write"]}

class Login(BaseModel):
    sub: str = Field(min_length=1, max_length=128)

def issue(sub: str) -> str:
    if sub not in USERS:
        raise HTTPException(status_code=404, detail="unknown user")
    now = int(time.time())
    return jwt.encode({"sub": sub, "scope": " ".join(USERS[sub]), "exp": now + 3600},
                     SECRET, algorithm=ALG)

def require_scope(scope: str):
    def dep(creds: HTTPAuthorizationCredentials = Depends(bearer)):
        if creds is None:
            raise HTTPException(status_code=401, detail="missing bearer token")
        try:
            claims = jwt.decode(creds.credentials, SECRET, algorithms=[ALG], options={"require": ["exp", "sub", "scope"]})
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="invalid token")
        if scope not in str(claims.get("scope", "")).split():
            log.info("forbidden: %s lacks %s", claims.get("sub"), scope)
            raise HTTPException(status_code=403, detail="insufficient_scope")
        return claims
    return dep

@app.post("/token")
def token(body: Login):
    log.info("issue token for %s", body.sub)
    return {"access_token": issue(body.sub), "token_type": "bearer", "expires_in": 3600}

@app.get("/read")
def read(p=Depends(require_scope("read"))):
    return {"user": p["sub"], "data": "ok"}

@app.delete("/write")
def write(p=Depends(require_scope("write"))):
    return {"user": p["sub"], "deleted": True}

if __name__ == "__main__":
    t = issue("admin")
    p = jwt.decode(t, SECRET, algorithms=[ALG])
    assert "write" in p["scope"]
    print("level4 ok")
