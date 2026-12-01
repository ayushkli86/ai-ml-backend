import os
os.environ["JWT_SECRET"] = "x" * 32
from level1_jwt_basic import issue, verify
from level4_rbac_scopes import issue as issue4

def test_level1_roundtrip():
    t = issue("alice")
    assert verify(t)["sub"] == "alice"

def test_level4_admin_has_write():
    t = issue4("admin")
    import jwt
    p = jwt.decode(t, os.environ["JWT_SECRET"], algorithms=["HS256"])
    assert "write" in p["scope"]
