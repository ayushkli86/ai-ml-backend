import os, time, uuid, jwt
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

SECRET = os.getenv("JWT_SECRET", "dev-secret-change-me")
ALG = "HS256"
app = FastAPI()
bearer = HTTPBearer()
REFRESH: dict[str, str] = {}  # jti -> sub

class Login(BaseModel):
    sub: str

def access(sub: str) -> str:
    now = int(time.time())
    return jwt.encode({"sub": sub, "type": "access", "exp": now + 900}, SECRET, algorithm=ALG)

def refresh(sub: str) -> str:
    jti = str(uuid.uuid4())
    REFRESH[jti] = sub
    now = int(time.time())
    return jwt.encode({"sub": sub, "type": "refresh", "jti": jti, "exp": now + 86400 * 7}, SECRET, algorithm=ALG)

@app.post("/token")
def token(body: Login):
    return {"access_token": access(body.sub), "refresh_token": refresh(body.sub), "token_type": "bearer"}

@app.post("/refresh")
def do_refresh(body: dict):
    tok = body.get("refresh_token")
    try:
        p = jwt.decode(tok, SECRET, algorithms=[ALG])
    except jwt.PyJWTError:
        raise HTTPException(401, "bad refresh")
    if p.get("type") != "refresh" or p["jti"] not in REFRESH:
        raise HTTPException(401, "revoked")
    sub = REFRESH.pop(p["jti"])  # rotate
    return {"access_token": access(sub), "refresh_token": refresh(sub), "token_type": "bearer"}

@app.get("/me")
def me(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    p = jwt.decode(creds.credentials, SECRET, algorithms=[ALG])
    if p.get("type") != "access":
        raise HTTPException(401, "not access")
    return {"sub": p["sub"]}

if __name__ == "__main__":
    r = refresh("alice")
    p = jwt.decode(r, SECRET, algorithms=[ALG])
    assert p["jti"] in REFRESH
    print("ok")
