"""TLS and certificate assessment using only the Python standard library."""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import socket
import ssl
import tempfile
import time
import warnings
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.models import Finding, ModuleResult
from modules.base import OWASP_A02, ScanContext, clip, mk
from utils.validators import NormalizedTarget

NAME = "tls"
_VERIFY_CODES = {10: "expired", 9: "not_yet_valid", 18: "self_signed", 19: "self_signed_in_chain",
                 20: "unknown_issuer", 21: "unknown_issuer", 62: "hostname_mismatch"}
_WEAK_CIPHER_RE = re.compile(r"(RC4|3DES|DES-CBC|NULL|EXPORT|MD5|ANON|_DES_)", re.I)
_PROTOCOLS = [("TLSv1.0", "TLSv1"), ("TLSv1.1", "TLSv1_1"), ("TLSv1.2", "TLSv1_2"), ("TLSv1.3", "TLSv1_3")]
_REJECT_HINTS = ("ALERT", "WRONG_VERSION_NUMBER", "EOF", "RESET", "HANDSHAKE_FAILURE")


# ---------------------------------------------------------------- pure helpers
def _flatten(rdns: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for rdn in rdns or ():
        for key, value in rdn:
            out[key] = value
    return out


def normalize_cert(raw: Dict[str, Any], der: bytes) -> Dict[str, Any]:
    """Convert ssl's cert dict into a JSON-friendly structure."""
    def ts(field: str) -> Optional[str]:
        value = raw.get(field)
        if not value:
            return None
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=timezone.utc).isoformat()

    return {
        "subject": _flatten(raw.get("subject")), "issuer": _flatten(raw.get("issuer")),
        "san": [f"{k}:{v}" for k, v in raw.get("subjectAltName", ())],
        "not_before": ts("notBefore"), "not_after": ts("notAfter"),
        "serial": raw.get("serialNumber"), "version": raw.get("version"),
        "sha256": hashlib.sha256(der).hexdigest(), "sha1": hashlib.sha1(der).hexdigest(),  # noqa: S324 - fingerprint only
    }


def hostname_matches(host: str, san: List[str], subject_cn: str = "") -> bool:
    """RFC 6125-style match: wildcard only as the full left-most label."""
    host = host.lower().rstrip(".")
    names = [s.split(":", 1)[1].lower() for s in san if s.upper().startswith(("DNS:", "IP ADDRESS:"))]
    if not names and subject_cn:
        names = [subject_cn.lower()]
    for name in names:
        if name == host:
            return True
        if name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]:
            return True
    return False


def decode_der(der: bytes) -> Dict[str, Any]:
    """Decode an unverified certificate (uses CPython's internal decoder; returns {} if unavailable)."""
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        return decoder(path)
    except Exception:  # noqa: BLE001
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# ---------------------------------------------------------------- network (sync, run in a thread)
def _connect(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def _handshake(ip: str, port: int, timeout: float, ctx: ssl.SSLContext, sni: Optional[str]) -> Dict[str, Any]:
    sock = _connect(ip, port, timeout)
    try:
        with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
            der = ssock.getpeercert(binary_form=True) or b""
            info: Dict[str, Any] = {"version": ssock.version(), "cipher": ssock.cipher(), "der": der,
                                    "cert": ssock.getpeercert() if ctx.verify_mode != ssl.CERT_NONE else {}}
            chain = getattr(ssock, "get_verified_chain", None)
            if chain is not None:
                try:
                    info["chain_length"] = len(chain())
                except Exception:  # noqa: BLE001
                    pass
            return info
    finally:
        sock.close()


def probe_protocol(ip: str, port: int, timeout: float, sni: Optional[str], attr: str) -> str:
    """Return accepted | rejected | untestable for one TLS version."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        version = getattr(ssl.TLSVersion, attr)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
        if attr in ("TLSv1", "TLSv1_1"):
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
    except (ValueError, AttributeError, ssl.SSLError):
        return "untestable"
    try:
        _handshake(ip, port, timeout, ctx, sni)
        return "accepted"
    except ssl.SSLError as exc:
        text = f"{getattr(exc, 'reason', '')} {exc}".upper()
        return "rejected" if any(h in text for h in _REJECT_HINTS) else "untestable"
    except (ConnectionError, socket.timeout, OSError):
        return "rejected"


def inspect_tls(host: str, ip: str, port: int, timeout: float, delay: float, is_ip: bool) -> Dict[str, Any]:
    sni = None if is_ip else host
    out: Dict[str, Any] = {"host": host, "ip": ip, "port": port, "verified": False}
    verify_ctx = ssl.create_default_context()
    if is_ip:
        verify_ctx.check_hostname = False
    try:
        info = _handshake(ip, port, timeout, verify_ctx, sni)
        out["verified"] = True
        out["negotiated"] = info
        out["cert"] = normalize_cert(info["cert"], info["der"])
    except ssl.SSLCertVerificationError as exc:
        out["verify_error"] = {"code": exc.verify_code, "message": exc.verify_message,
                               "kind": _VERIFY_CODES.get(exc.verify_code, "other")}
    except (ssl.SSLError, ConnectionError, socket.timeout, OSError) as exc:
        out["connect_error"] = f"{exc.__class__.__name__}: {exc}"
        return out

    if not out["verified"]:
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        try:
            info = _handshake(ip, port, timeout, unverified, sni)
            out["negotiated"] = info
            raw = decode_der(info["der"])
            out["cert"] = normalize_cert(raw, info["der"]) if raw else {
                "sha256": hashlib.sha256(info["der"]).hexdigest(), "san": [], "subject": {}, "issuer": {}}
        except (ssl.SSLError, OSError) as exc:
            out["connect_error"] = f"{exc.__class__.__name__}: {exc}"
            return out

    protocols: Dict[str, str] = {}
    for label, attr in _PROTOCOLS:
        time.sleep(delay)
        protocols[label] = probe_protocol(ip, port, timeout, sni, attr)
    out["protocols"] = protocols
    return out


# ---------------------------------------------------------------- analysis (pure)
def build_findings(info: Dict[str, Any], host: str, warn_days: int = 30,
                   now: Optional[datetime] = None) -> List[Finding]:
    now = now or datetime.now(timezone.utc)
    comp = f"{host}:{info.get('port', 443)}"
    out: List[Finding] = []
    cat = dict(category="Transport Security", owasp=[OWASP_A02])

    if "connect_error" in info:
        err = info["connect_error"]
        refused = any(k in err for k in ("ConnectionRefused", "timed out", "timeout", "Timeout"))
        out.append(mk(NAME, "HTTPS/TLS service not reachable" if refused else "TLS handshake failed",
                      "MEDIUM" if refused else "LOW", "MEDIUM", comp,
                      "A TLS connection could not be established.", "Traffic to this host may only be available unencrypted.",
                      "Serve the site over HTTPS with a valid certificate.", evidence=[clip(err)], kind="potential",
                      cwe=["CWE-319"], fp="The service may use a non-standard port, or filter this scanner's address.", **cat))
        return out

    cert = info.get("cert", {})
    ve = info.get("verify_error")
    kind = ve["kind"] if ve else None
    ev = [f"Verification: {ve['message']} (code {ve['code']})"] if ve else []

    if kind == "expired":
        out.append(mk(NAME, "TLS certificate has expired", "HIGH", "CONFIRMED", comp,
                      "The server presents an expired certificate.", "Browsers show a full-page warning and users cannot safely connect.",
                      "Renew and deploy a new certificate; automate renewal (e.g. ACME).", evidence=ev + [f"notAfter: {cert.get('not_after')}"],
                      cwe=["CWE-324"], **cat))
    elif kind == "not_yet_valid":
        out.append(mk(NAME, "TLS certificate is not yet valid", "HIGH", "CONFIRMED", comp,
                      "The certificate validity period starts in the future.", "Clients reject the connection.",
                      "Deploy a currently valid certificate and check server clock accuracy.", evidence=ev + [f"notBefore: {cert.get('not_before')}"],
                      cwe=["CWE-295"], fp="A wrong clock on the scanning device can cause this.", **cat))
    elif kind in ("self_signed", "self_signed_in_chain"):
        out.append(mk(NAME, "TLS certificate is self-signed or untrusted", "HIGH", "CONFIRMED", comp,
                      "The chain terminates in a certificate that public trust stores do not trust.", "Users cannot authenticate the server; man-in-the-middle attacks are easier.",
                      "Use a certificate from a publicly trusted CA.", evidence=ev, cwe=["CWE-295"],
                      fp="Acceptable for internal systems that distribute their own CA.", **cat))
    elif kind == "unknown_issuer":
        out.append(mk(NAME, "Certificate chain cannot be validated", "MEDIUM", "HIGH", comp,
                      "The issuer could not be chained to a trusted root.", "Some clients will reject the connection.",
                      "Send the full chain (leaf plus intermediates) from the server.", evidence=ev, cwe=["CWE-295"],
                      fp="The scanning device's CA store may be outdated (common on minimal environments).", **cat))
    elif kind == "other":
        out.append(mk(NAME, "Certificate verification failed", "MEDIUM", "MEDIUM", comp,
                      "The certificate failed verification for a reason not classified by this tool.", "Clients may reject the connection.",
                      "Investigate the verification error.", evidence=ev, cwe=["CWE-295"], kind="potential", **cat))

    san, cn = cert.get("san", []), cert.get("subject", {}).get("commonName", "")
    mismatch = kind == "hostname_mismatch" or (not info.get("verified") and bool(san or cn) and not hostname_matches(host, san, cn))
    if mismatch:
        out.append(mk(NAME, "Certificate does not match the hostname", "HIGH", "CONFIRMED" if kind == "hostname_mismatch" else "HIGH", comp,
                      f"The certificate names ({clip(', '.join(san[:6]) or cn)}) do not cover '{host}'.",
                      "Browsers will block the connection; this may also indicate a misrouted or shared-hosting default certificate.",
                      "Issue a certificate that includes this hostname in its Subject Alternative Names.", evidence=ev + [f"SAN: {clip(', '.join(san[:8]))}"],
                      cwe=["CWE-297"], **cat))

    na = cert.get("not_after")
    if na and kind != "expired":
        days = (datetime.fromisoformat(na) - now).days
        if days <= 7:
            out.append(mk(NAME, "Certificate expires within 7 days", "MEDIUM", "CONFIRMED", comp,
                          f"The certificate expires in {days} day(s).", "An outage with browser warnings is imminent.",
                          "Renew immediately and verify automated renewal.", evidence=[f"notAfter: {na}"], cwe=["CWE-324"], **cat))
        elif days <= warn_days:
            out.append(mk(NAME, f"Certificate expires within {warn_days} days", "LOW", "CONFIRMED", comp,
                          f"The certificate expires in {days} days.", "Expiry will cause warnings if renewal is missed.",
                          "Schedule renewal and verify automation.", evidence=[f"notAfter: {na}"], cwe=["CWE-324"], **cat))
    nb = cert.get("not_before")
    if na and nb:
        span = (datetime.fromisoformat(na) - datetime.fromisoformat(nb)).days
        if span > 398 and datetime.fromisoformat(nb) > datetime(2020, 9, 1, tzinfo=timezone.utc):
            out.append(mk(NAME, "Certificate validity exceeds 398 days", "INFO", "CONFIRMED", comp,
                          f"Validity is {span} days; publicly trusted certificates issued after 2020-09-01 are limited to 398 days.",
                          "Browsers may distrust the certificate.", "Use shorter-lived certificates.", evidence=[f"{nb} -> {na}"],
                          fp="Private CAs are not bound by this limit.", **cat))

    protos = info.get("protocols", {})
    for label in ("TLSv1.0", "TLSv1.1"):
        if protos.get(label) == "accepted":
            out.append(mk(NAME, f"Deprecated protocol {label} accepted", "MEDIUM", "CONFIRMED", comp,
                          f"The server completes a handshake using {label}, deprecated by RFC 8996.",
                          "Legacy protocols have known weaknesses and fail compliance requirements (e.g. PCI DSS).",
                          "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.", evidence=[f"{label}: accepted"], cwe=["CWE-326"], **cat))
    if protos.get("TLSv1.3") == "rejected":
        out.append(mk(NAME, "TLS 1.3 not supported", "INFO", "MEDIUM", comp,
                      "The server rejected a TLS 1.3-only handshake.", "Misses TLS 1.3 performance and security improvements.",
                      "Enable TLS 1.3.", evidence=["TLSv1.3: rejected"], kind="informational",
                      fp="Some reverse proxies terminate TLS 1.3 elsewhere.", **cat))

    neg = info.get("negotiated", {})
    cipher = neg.get("cipher")
    if cipher and (_WEAK_CIPHER_RE.search(cipher[0]) or (cipher[2] or 128) < 128):
        out.append(mk(NAME, "Weak cipher negotiated", "HIGH", "CONFIRMED", comp,
                      f"The server negotiated {cipher[0]} ({cipher[2]} bits).", "Weak ciphers can be broken or downgraded.",
                      "Restrict cipher suites to AEAD suites (AES-GCM, ChaCha20-Poly1305).", evidence=[f"Cipher: {cipher[0]}"],
                      cwe=["CWE-327"], **cat))
    return out


def recommendations(info: Dict[str, Any]) -> List[str]:
    recs = ["Support only TLS 1.2 and TLS 1.3 with AEAD cipher suites.",
            "Automate certificate renewal and monitor expiry.",
            "Enable HSTS once all subdomains are HTTPS-ready."]
    if info.get("protocols", {}).get("TLSv1.3") == "rejected":
        recs.append("Enable TLS 1.3.")
    return recs


async def run(target: NormalizedTarget, ctx: ScanContext) -> ModuleResult:
    res = ModuleResult(NAME)
    started = time.monotonic()
    host, port = target.host, target.port or 443
    decision = ctx.scope.check(host)
    if not decision.allowed:
        res.status = "skipped"
        res.errors.append(f"Blocked by scope: {decision.reason}")
        return res

    ips: List[str] = []
    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        for fam, _t, _p, _c, sa in infos:
            ip = sa[0]
            if ip not in ips and ctx.scope.check_ip(ip).allowed:
                ips.append(ip)
    except OSError as exc:
        res.status = "error"
        res.errors.append(f"DNS resolution failed: {exc}")
        return res
    if not ips:
        res.status = "skipped"
        res.errors.append("No permitted IP address (all resolved addresses are out of scope).")
        return res

    delay = 1.0 / ctx.config.rate_limit
    info = await asyncio.to_thread(inspect_tls, host, ips[0], port, ctx.config.timeout, delay, target.is_ip)
    ctx.shared["tls_info"] = info
    safe = {k: v for k, v in info.items() if k != "negotiated"}
    neg = info.get("negotiated") or {}
    safe["negotiated"] = {"version": neg.get("version"), "cipher": list(neg["cipher"]) if neg.get("cipher") else None,
                          "chain_length": neg.get("chain_length")}
    safe["recommendations"] = recommendations(info)
    safe["resolved_ips_tested"] = ips[:1]
    res.data = safe
    for f in build_findings(info, host, ctx.config.tls_expiry_warn_days):
        res.add(f)
    if "connect_error" in info:
        res.status = "partial"
    res.notes.append("Legacy protocol probes may report 'untestable' when the local OpenSSL build refuses those versions.")
    res.duration_ms = int((time.monotonic() - started) * 1000)
    return res
