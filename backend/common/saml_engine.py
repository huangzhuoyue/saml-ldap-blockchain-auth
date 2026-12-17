import base64
import copy
import datetime as dt
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from lxml import etree

SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
DS_NS = "http://www.w3.org/2000/09/xmldsig#"

NSMAP_RESPONSE = {"samlp": SAMLP_NS, "saml": SAML_NS}
NSMAP_ASSERTION = {"saml": SAML_NS}
NSMAP_DS = {"ds": DS_NS}

SAFE_XML_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    dtd_validation=False,
    load_dtd=False,
    huge_tree=False,
)


class SAMLVerificationError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class SAMLAssertionData:
    assertion_id: str
    issuer: str
    uid: str
    dn: str
    cn: str
    mail: str
    role: str
    department: str
    not_on_or_after: str
    raw_xml: str


def _iso_utc(delta_seconds: int = 0) -> str:
    now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=delta_seconds)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_utc(ts: str) -> dt.datetime:
    return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def build_authn_request(sp_entity_id: str, acs_url: str, idp_sso_url: str) -> Tuple[str, str]:
    req_id = f"_req_{secrets.token_hex(12)}"
    req = etree.Element(
        f"{{{SAMLP_NS}}}AuthnRequest",
        nsmap={"samlp": SAMLP_NS, "saml": SAML_NS},
        ID=req_id,
        Version="2.0",
        IssueInstant=_iso_utc(0),
        Destination=idp_sso_url,
        AssertionConsumerServiceURL=acs_url,
        ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
    )
    issuer = etree.SubElement(req, f"{{{SAML_NS}}}Issuer")
    issuer.text = sp_entity_id
    xml_bytes = etree.tostring(req, encoding="utf-8", xml_declaration=True)
    return req_id, base64.b64encode(xml_bytes).decode("ascii")


def build_signed_saml_response(
    *,
    issuer_entity_id: str,
    sp_entity_id: str,
    acs_url: str,
    dn: str,
    uid: str,
    cn: str,
    mail: str,
    role: str,
    department: str,
    private_key,
    in_response_to: Optional[str] = None,
    ttl_seconds: int = 300,
) -> Tuple[str, str]:
    """Builds and signs a SAML 2.0 Response using Exclusive C14N and RSA-2048/SHA-256."""
    response_id = f"_resp_{secrets.token_hex(12)}"
    assertion_id = f"_assert_{secrets.token_hex(12)}"
    now_iso = _iso_utc(0)
    not_before = _iso_utc(-30)
    not_on_or_after = _iso_utc(ttl_seconds)

    resp_attrs = {
        "ID": response_id,
        "Version": "2.0",
        "IssueInstant": now_iso,
        "Destination": acs_url,
    }
    if in_response_to:
        resp_attrs["InResponseTo"] = in_response_to

    response = etree.Element(f"{{{SAMLP_NS}}}Response", nsmap=NSMAP_RESPONSE, **resp_attrs)
    resp_issuer = etree.SubElement(response, f"{{{SAML_NS}}}Issuer")
    resp_issuer.text = issuer_entity_id

    status = etree.SubElement(response, f"{{{SAMLP_NS}}}Status")
    etree.SubElement(
        status,
        f"{{{SAMLP_NS}}}StatusCode",
        Value="urn:oasis:names:tc:SAML:2.0:status:Success",
    )

    assertion = etree.SubElement(
        response,
        f"{{{SAML_NS}}}Assertion",
        nsmap=NSMAP_ASSERTION,
        ID=assertion_id,
        Version="2.0",
        IssueInstant=now_iso,
    )
    assert_issuer = etree.SubElement(assertion, f"{{{SAML_NS}}}Issuer")
    assert_issuer.text = issuer_entity_id

    subject = etree.SubElement(assertion, f"{{{SAML_NS}}}Subject")
    name_id = etree.SubElement(
        subject,
        f"{{{SAML_NS}}}NameID",
        Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    )
    name_id.text = uid
    subj_conf = etree.SubElement(
        subject,
        f"{{{SAML_NS}}}SubjectConfirmation",
        Method="urn:oasis:names:tc:SAML:2.0:cm:bearer",
    )
    subj_conf_data_attrs = {"NotOnOrAfter": not_on_or_after, "Recipient": acs_url}
    if in_response_to:
        subj_conf_data_attrs["InResponseTo"] = in_response_to
    etree.SubElement(subj_conf, f"{{{SAML_NS}}}SubjectConfirmationData", **subj_conf_data_attrs)

    conditions = etree.SubElement(
        assertion,
        f"{{{SAML_NS}}}Conditions",
        NotBefore=not_before,
        NotOnOrAfter=not_on_or_after,
    )
    aud_rest = etree.SubElement(conditions, f"{{{SAML_NS}}}AudienceRestriction")
    audience = etree.SubElement(aud_rest, f"{{{SAML_NS}}}Audience")
    audience.text = sp_entity_id

    authn_stmt = etree.SubElement(
        assertion,
        f"{{{SAML_NS}}}AuthnStatement",
        AuthnInstant=now_iso,
        SessionIndex=f"_sess_{secrets.token_hex(8)}",
    )
    authn_ctx = etree.SubElement(authn_stmt, f"{{{SAML_NS}}}AuthnContext")
    ctx_ref = etree.SubElement(authn_ctx, f"{{{SAML_NS}}}AuthnContextClassRef")
    ctx_ref.text = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

    attr_stmt = etree.SubElement(assertion, f"{{{SAML_NS}}}AttributeStatement")
    attributes = {
        "dn": dn,
        "uid": uid,
        "cn": cn,
        "mail": mail,
        "role": role,
        "department": department,
    }
    for attr_name, attr_val in attributes.items():
        attr_el = etree.SubElement(attr_stmt, f"{{{SAML_NS}}}Attribute", Name=attr_name)
        val_el = etree.SubElement(attr_el, f"{{{SAML_NS}}}AttributeValue")
        val_el.text = attr_val

    # Canonicalize Assertion before inserting enveloped <ds:Signature>.
    assertion_c14n = etree.tostring(assertion, method="c14n", exclusive=True, with_comments=False)
    digest_b64 = base64.b64encode(hashlib.sha256(assertion_c14n).digest()).decode("ascii")

    sig_el = etree.Element(f"{{{DS_NS}}}Signature", nsmap=NSMAP_DS)
    signed_info = etree.SubElement(sig_el, f"{{{DS_NS}}}SignedInfo")
    etree.SubElement(
        signed_info,
        f"{{{DS_NS}}}CanonicalizationMethod",
        Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
    )
    etree.SubElement(
        signed_info,
        f"{{{DS_NS}}}SignatureMethod",
        Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    )
    ref = etree.SubElement(signed_info, f"{{{DS_NS}}}Reference", URI=f"#{assertion_id}")
    transforms = etree.SubElement(ref, f"{{{DS_NS}}}Transforms")
    etree.SubElement(
        transforms,
        f"{{{DS_NS}}}Transform",
        Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature",
    )
    etree.SubElement(
        transforms,
        f"{{{DS_NS}}}Transform",
        Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
    )
    etree.SubElement(
        ref,
        f"{{{DS_NS}}}DigestMethod",
        Algorithm="http://www.w3.org/2001/04/xmlenc#sha256",
    )
    digest_el = etree.SubElement(ref, f"{{{DS_NS}}}DigestValue")
    digest_el.text = digest_b64

    signed_info_c14n = etree.tostring(
        signed_info, method="c14n", exclusive=True, with_comments=False
    )
    signature_bytes = private_key.sign(
        signed_info_c14n,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    sig_val_el = etree.SubElement(sig_el, f"{{{DS_NS}}}SignatureValue")
    sig_val_el.text = base64.b64encode(signature_bytes).decode("ascii")

    # Insert <ds:Signature> immediately after <saml:Issuer> inside <saml:Assertion>.
    assertion.insert(1, sig_el)

    xml_str = etree.tostring(response, encoding="utf-8", xml_declaration=True).decode("utf-8")
    b64_resp = base64.b64encode(xml_str.encode("utf-8")).decode("ascii")
    return b64_resp, xml_str


def verify_saml_response(
    saml_response_b64: str,
    public_key,
    expected_audience: Optional[str] = None,
) -> SAMLAssertionData:
    """Strictly verifies a SAML 2.0 XML response (anti-XSW & anti-XXE) and extracts attributes."""
    try:
        xml_bytes = base64.b64decode(saml_response_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", f"Invalid Base64 SAMLResponse: {exc}")

    try:
        root = etree.fromstring(xml_bytes, parser=SAFE_XML_PARSER)
    except etree.XMLSyntaxError as exc:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", f"Malformed XML: {exc}")

    if root.tag != f"{{{SAMLP_NS}}}Response":
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Root element is not samlp:Response")

    # Anti-XSW structural checks: exactly one Assertion and one Signature bound to its ID.
    assertions = root.findall(f".//{{{SAML_NS}}}Assertion")
    if len(assertions) != 1:
        raise SAMLVerificationError(
            "SAML_SIGNATURE_INVALID", f"Expected exactly 1 Assertion, found {len(assertions)}"
        )
    assertion = assertions[0]
    if assertion.getparent() is not root:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Assertion is not direct child of Response")

    assertion_id = assertion.get("ID")
    if not assertion_id:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Assertion missing ID")

    signatures = root.findall(f".//{{{DS_NS}}}Signature")
    if len(signatures) != 1:
        raise SAMLVerificationError(
            "SAML_SIGNATURE_INVALID", f"Expected exactly 1 ds:Signature, found {len(signatures)}"
        )
    sig_el = signatures[0]
    if sig_el.getparent() is not assertion:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Signature does not belong to Assertion")

    signed_info = sig_el.find(f"{{{DS_NS}}}SignedInfo")
    sig_val_el = sig_el.find(f"{{{DS_NS}}}SignatureValue")
    if signed_info is None or sig_val_el is None or not sig_val_el.text:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Missing SignedInfo or SignatureValue")

    refs = signed_info.findall(f"{{{DS_NS}}}Reference")
    if len(refs) != 1 or refs[0].get("URI") != f"#{assertion_id}":
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Reference URI does not match Assertion ID")

    digest_el = refs[0].find(f"{{{DS_NS}}}DigestValue")
    if digest_el is None or not digest_el.text:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Missing DigestValue")

    # 1. Verify RSA signature over SignedInfo C14N.
    signed_info_c14n = etree.tostring(
        signed_info, method="c14n", exclusive=True, with_comments=False
    )
    try:
        sig_bytes = base64.b64decode(sig_val_el.text.strip().encode("ascii"))
        public_key.verify(sig_bytes, signed_info_c14n, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, Exception):
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "RSA signature verification failed")

    # 2. Verify SHA-256 digest of enveloped Assertion (with Signature removed).
    assertion_copy = copy.deepcopy(assertion)
    sig_in_copy = assertion_copy.find(f"{{{DS_NS}}}Signature")
    if sig_in_copy is not None:
        assertion_copy.remove(sig_in_copy)
    assertion_c14n = etree.tostring(
        assertion_copy, method="c14n", exclusive=True, with_comments=False
    )
    computed_digest = base64.b64encode(hashlib.sha256(assertion_c14n).digest()).decode("ascii")
    if not hmac.compare_digest(computed_digest, digest_el.text.strip()):
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Assertion XML digest mismatch")

    # 3. Validate Conditions timestamps and optional Audience.
    conditions = assertion.find(f"{{{SAML_NS}}}Conditions")
    if conditions is None:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Missing Conditions")
    not_before_str = conditions.get("NotBefore")
    not_on_or_after_str = conditions.get("NotOnOrAfter")
    if not not_before_str or not not_on_or_after_str:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Missing assertion validity timestamps")

    now = dt.datetime.now(dt.timezone.utc)
    if now + dt.timedelta(seconds=30) < _parse_iso_utc(not_before_str):
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Assertion not yet valid")
    if now - dt.timedelta(seconds=30) >= _parse_iso_utc(not_on_or_after_str):
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Assertion expired")

    if expected_audience:
        aud_el = conditions.find(f"{{{SAML_NS}}}AudienceRestriction/{{{SAML_NS}}}Audience")
        if aud_el is None or (aud_el.text or "").strip() != expected_audience:
            raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Audience mismatch")

    issuer_el = assertion.find(f"{{{SAML_NS}}}Issuer")
    issuer = (issuer_el.text or "").strip() if issuer_el is not None else ""

    attrs: Dict[str, str] = {}
    for attr_el in assertion.findall(f"{{{SAML_NS}}}AttributeStatement/{{{SAML_NS}}}Attribute"):
        name = attr_el.get("Name")
        val_el = attr_el.find(f"{{{SAML_NS}}}AttributeValue")
        if name and val_el is not None and val_el.text is not None:
            attrs[name] = val_el.text.strip()

    name_id_el = assertion.find(f"{{{SAML_NS}}}Subject/{{{SAML_NS}}}NameID")
    uid = attrs.get("uid") or ((name_id_el.text or "").strip() if name_id_el is not None else "")
    dn = attrs.get("dn", "")
    if not uid or not dn:
        raise SAMLVerificationError("SAML_SIGNATURE_INVALID", "Assertion missing uid or dn attribute")

    return SAMLAssertionData(
        assertion_id=assertion_id,
        issuer=issuer,
        uid=uid,
        dn=dn,
        cn=attrs.get("cn", uid),
        mail=attrs.get("mail", ""),
        role=attrs.get("role", "user"),
        department=attrs.get("department", ""),
        not_on_or_after=not_on_or_after_str,
        raw_xml=xml_bytes.decode("utf-8"),
    )
