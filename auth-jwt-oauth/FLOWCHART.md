# JWT/OAuth Flow (Newcomer Guide)

## Basics
- **Authentication**: prove who you are.
- **Authorization**: what you can do.
- **JWT**: signed JSON with claims (`sub`, `exp`, `scope`). Stateless.
- **OAuth2 client credentials**: machine-to-machine token issuance.

## Level flow
```mermaid
flowchart TD
  A[Client] -->|POST /token {sub}| B[Level1: issue JWT]
  B --> C[Client stores token]
  C -->|Authorization: Bearer| D[Level1: verify JWT]
  D --> E{valid?}
  E -- yes --> F[return user]
  E -- no --> G[401]

  H[Level2: refresh token] --> I[rotate on /refresh]
  I --> J[reuse detected -> revoke family]

  K[Level3: client_credentials] --> L[token with scope]
  L --> M[Level4: scope check]
  M --> N{scope ok?}
  N -- yes --> O[200]
  N -- no --> P[403]
```

## Structure definitions
- `sub`: subject (user/client id)
- `exp`: expiry (unix seconds)
- `iat`: issued at
- `scope`: space-separated permissions
- `jti`: unique token id (refresh)
- `family`: refresh token family for reuse detection

## Levels
1. Basic JWT issue/verify
2. Refresh token rotation + reuse detection
3. OAuth2 client credentials
4. Scopes/RBAC

## Use-case apps to try
- Postman: test token endpoints and Bearer auth.
- jwt.io: decode/verify tokens (dev only; never paste prod secrets).
- OAuth2 Playground (Google): client credentials + scopes.
- Hoppscotch/Insomnia: quick REST checks.
- A small FastAPI app: protect `/me` with Bearer token.

## Learning sites
- jwt.io/introduction
- oauth.net/2
- FastAPI security docs
- OWASP JWT cheat sheet
