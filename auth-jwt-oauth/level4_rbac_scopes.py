import os, time, jwt
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

SECRET = os.getenv("JWT_SECRET", "dev-secret-change-me")
ALG = "HS256"
app = FastAPI()
bearer = HTTPBearer()

USERS = {"alice": ["read"], "admin": ["read", "write"]}

def issue(sub: str) -> str:
    now = int(time.time())
    return jwt.encode({"sub": sub, "scope": " ".join(USERS[sub]), "exp": now + 3600}, SECRET, algorithm=ALG)

def require_scope(scope: str):
    def dep(creds: HTTPAuthorizationCredentials = Depends(bearer)):
        p = jwt.decode(creds.credentials, SECRET, algorithms=[ALG])
        if scope not in p.get("scope", "").split():
            raise HTTPException(403, "insufficient_scope")
        return p
    return dep

@app.post("/token/{user}")
def token(user: str):
    if user not in USERS:
        raise HTTPException(404)
    return {"access_token": issue(user), "token_type": "bearer"}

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
    print("ok")
