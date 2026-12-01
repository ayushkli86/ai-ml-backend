import os, time, jwt
from fastapi import FastAPI, HTTPException, Form

SECRET = os.getenv("JWT_SECRET", "dev-secret-change-me")
ALG = "HS256"
CLIENTS = {"demo-client": "demo-secret"}  # client_id: client_secret
app = FastAPI()

@app.post("/oauth/token")
def token(grant_type: str = Form(...), client_id: str = Form(...), client_secret: str = Form(...), scope: str = Form("")):
    if grant_type != "client_credentials":
        raise HTTPException(400, "unsupported_grant_type")
    if CLIENTS.get(client_id) != client_secret:
        raise HTTPException(401, "invalid_client")
    now = int(time.time())
    tok = jwt.encode({"sub": client_id, "scope": scope, "exp": now + 3600}, SECRET, algorithm=ALG)
    return {"access_token": tok, "token_type": "bearer", "expires_in": 3600, "scope": scope}

if __name__ == "__main__":
    import urllib.parse, urllib.request
    data = urllib.parse.urlencode({"grant_type":"client_credentials","client_id":"demo-client","client_secret":"demo-secret","scope":"read"}).encode()
    # local smoke not server; just encode
    print("ok")
