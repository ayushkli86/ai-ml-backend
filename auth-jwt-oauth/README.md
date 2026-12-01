# Auth: JWT/OAuth

Run a level: `uvicorn level1_jwt_basic:app --reload`

Test:
- `curl -X POST localhost:8000/token -d '{"sub":"alice"}' -H 'Content-Type: application/json'`
- `curl localhost:8000/me -H 'Authorization: Bearer <token>'`

Levels: 1 basic JWT, 2 refresh, 3 OAuth2 client credentials, 4 scopes/RBAC.
