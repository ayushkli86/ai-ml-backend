import os, time, jwt
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

SECRET = os.getenv("JWT_SECRET", "dev-secret-change-me")
ALG = "HS256"
app = FastAPI()
bearer = HTTPBearer()

class Login(BaseModel):
    sub: str

def issue(sub: str, minutes: int = 15) -> str:
    now = int(time.time())
    return jwt.encode({"sub": sub, "iat": now, "exp": now + minutes * 60}, SECRET, algorithm=ALG)

def verify(tok: str) -> dict:
    try:
        return jwt.decode(tok, SECRET, algorithms=[ALG])
    except jwt.PyJWTError as e:
        raise HTTPException(401, str(e))

@app.post("/token")
def token(body: Login):
    return {"access_token": issue(body.sub), "token_type": "bearer"}

@app.get("/me")
def me(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    return verify(creds.credentials)

if __name__ == "__main__":
    t = issue("alice")
    assert verify(t)["sub"] == "alice"
    print("ok", t)
