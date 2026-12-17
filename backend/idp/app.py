import html
import time
from typing import Optional

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from backend.common.config import (
    IDP_ENTITY_ID,
    IDP_PRIV_KEY_PATH,
    IDP_PUB_KEY_PATH,
    IDP_URL,
    LDAP_DB_PATH,
    SP_ENTITY_ID,
    SP_URL,
    ensure_runtime_dirs,
)
from backend.common.crypto_utils import ensure_idp_rsa_keypair
from backend.common.ldap_store import LDAPDirectoryStore
from backend.common.saml_engine import build_signed_saml_response

ensure_runtime_dirs()
idp_private_key, idp_public_key, idp_public_pem = ensure_idp_rsa_keypair(
    IDP_PRIV_KEY_PATH, IDP_PUB_KEY_PATH
)
ldap_store = LDAPDirectoryStore(LDAP_DB_PATH)

app = FastAPI(title="SAML 2.0 + LDAP Identity Provider (IdP)", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class APILoginRequest(BaseModel):
    uid: str
    password: str
    request_id: Optional[str] = None
    acs_url: Optional[str] = None


class ForgeTamperedSAMLRequest(BaseModel):
    uid: str = "superadmin"
    dn: str = "uid=superadmin,ou=admin,dc=xauat,dc=edu,dc=cn"
    cn: str = "Super Admin (Forged)"
    mail: str = "superadmin@xauat.edu.cn"
    role: str = "superadmin"
    department: str = "信息化中心"
    acs_url: Optional[str] = None


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "saml-ldap-idp",
        "entity_id": IDP_ENTITY_ID,
        "users_count": len(ldap_store.list_users()),
    }


@app.get("/idp/metadata")
def idp_metadata():
    return {
        "entity_id": IDP_ENTITY_ID,
        "sso_url": f"{IDP_URL}/idp/sso",
        "api_login_url": f"{IDP_URL}/idp/api/login",
        "public_key_pem": idp_public_pem,
    }


@app.get("/idp/api/users")
def list_directory_users():
    return {"users": [u.to_dict() for u in ldap_store.list_users()]}


@app.get("/idp/sso")
def idp_sso(
    request: Request,
    SAMLRequest: Optional[str] = None,
    RelayState: Optional[str] = None,
    format: Optional[str] = None,
):
    if format == "json" or "application/json" in request.headers.get("accept", ""):
        return {
            "service": "idp_sso",
            "entity_id": IDP_ENTITY_ID,
            "saml_request_received": bool(SAMLRequest),
            "relay_state": RelayState or "",
            "login_endpoint": f"{IDP_URL}/idp/login",
        }
    page = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>XAUAT SAML/LDAP IdP 登录</title></head>
<body style="font-family:sans-serif;max-width:420px;margin:60px auto;padding:24px;border:1px solid #ddd;border-radius:8px;">
  <h2>机构统一身份认证 (LDAP + SAML IdP)</h2>
  <p style="color:#555;font-size:14px;">演示账号：alice / Alice@2026!，bob / Bob@2026!，dave / Dave@2026!</p>
  <form method="post" action="/idp/login">
    <input type="hidden" name="acs_url" value="{html.escape(SP_URL)}/saml/acs" />
    <div style="margin-bottom:12px;">
      <label>用户名 (UID):</label><br/>
      <input name="uid" value="alice" style="width:100%;padding:8px;box-sizing:border-box;" />
    </div>
    <div style="margin-bottom:12px;">
      <label>口令 (Password):</label><br/>
      <input type="password" name="password" value="Alice@2026!" style="width:100%;padding:8px;box-sizing:border-box;" />
    </div>
    <button type="submit" style="padding:10px 18px;background:#1d4ed8;color:#fff;border:none;border-radius:6px;cursor:pointer;">
      LDAP 验证并签发 SAML 断言
    </button>
  </form>
</body>
</html>"""
    return HTMLResponse(page)


@app.post("/idp/login")
def idp_form_login(
    uid: str = Form(...),
    password: str = Form(...),
    acs_url: str = Form(default=f"{SP_URL}/saml/acs"),
    in_response_to: Optional[str] = Form(default=None),
):
    user = ldap_store.bind(uid, password)
    if user is None:
        return HTMLResponse(
            "<h3>LDAP 认证失败：用户名或口令错误</h3><a href='/idp/sso'>返回重试</a>",
            status_code=401,
        )
    saml_b64, _ = build_signed_saml_response(
        issuer_entity_id=IDP_ENTITY_ID,
        sp_entity_id=SP_ENTITY_ID,
        acs_url=acs_url,
        dn=user.dn,
        uid=user.uid,
        cn=user.cn,
        mail=user.mail,
        role=user.role,
        department=user.department,
        private_key=idp_private_key,
        in_response_to=in_response_to,
    )
    auto_post = f"""<!DOCTYPE html>
<html><body onload="document.forms[0].submit()">
  <p>LDAP 验证通过，正在向 SP 网关提交 SAMLResponse...</p>
  <form method="post" action="{html.escape(acs_url)}">
    <input type="hidden" name="SAMLResponse" value="{html.escape(saml_b64)}" />
    <noscript><button type="submit">继续</button></noscript>
  </form>
</body></html>"""
    return HTMLResponse(auto_post)


@app.post("/idp/api/login")
def idp_api_login(payload: APILoginRequest):
    t0 = time.perf_counter()
    user = ldap_store.bind(payload.uid.strip(), payload.password)
    t1 = time.perf_counter()
    if user is None:
        raise HTTPException(
            status_code=401,
            detail={"code": "LDAP_BIND_FAILED", "message": "Invalid UID or password"},
        )
    acs_url = payload.acs_url or f"{SP_URL}/saml/acs"
    saml_b64, xml_str = build_signed_saml_response(
        issuer_entity_id=IDP_ENTITY_ID,
        sp_entity_id=SP_ENTITY_ID,
        acs_url=acs_url,
        dn=user.dn,
        uid=user.uid,
        cn=user.cn,
        mail=user.mail,
        role=user.role,
        department=user.department,
        private_key=idp_private_key,
        in_response_to=payload.request_id,
    )
    t2 = time.perf_counter()
    return JSONResponse(
        {
            "ok": True,
            "user": user.to_dict(),
            "saml_response": saml_b64,
            "assertion_xml": xml_str,
            "timings_ms": {
                "ldap_bind_ms": round((t1 - t0) * 1000, 3),
                "saml_sign_ms": round((t2 - t1) * 1000, 3),
            },
        }
    )


@app.post("/idp/api/demo/forge_tampered_saml")
def demo_forge_tampered_saml(payload: ForgeTamperedSAMLRequest):
    """
    Demo/Test endpoint simulating a compromised IdP signing key (Golden SAML)
    where an attacker issues a valid RSA-signed SAML assertion for an arbitrary
    or unanchored DN/UID without knowing the user's non-custodial wallet key.
    """
    acs_url = payload.acs_url or f"{SP_URL}/saml/acs"
    saml_b64, xml_str = build_signed_saml_response(
        issuer_entity_id=IDP_ENTITY_ID,
        sp_entity_id=SP_ENTITY_ID,
        acs_url=acs_url,
        dn=payload.dn,
        uid=payload.uid,
        cn=payload.cn,
        mail=payload.mail,
        role=payload.role,
        department=payload.department,
        private_key=idp_private_key,
    )
    return {
        "ok": True,
        "simulated_threat": "Golden SAML / XSW Privilege Escalation",
        "forged_identity": {"dn": payload.dn, "uid": payload.uid, "role": payload.role},
        "saml_response": saml_b64,
        "assertion_xml": xml_str,
    }
