"""DNS intelligence: records, TTLs, SPF/DMARC/DKIM, DNSSEC presence, consistency checks.

Note: this file is named dns.py inside the 'modules' package; it imports the third-party
'dnspython' package as top-level 'dns', which works because the project root (not modules/)
is on sys.path.
"""
from __future__ import annotations

import asyncio
import base64
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

try:
    import dns.exception
    import dns.flags
    import dns.resolver
except ImportError:  # pragma: no cover
    dns = None  # type: ignore[assignment]

from core.models import ModuleResult
from modules.base import OWASP_A05, ScanContext, clip, mk
from utils.validators import NormalizedTarget

NAME = "dns"
RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
NOT_VULN = "A missing record is a configuration observation, not proof of an exploitable vulnerability."


@dataclass
class DnsAnswer:
    status: str                       # ok | nodata | nxdomain | servfail | timeout | error
    records: List[str] = field(default_factory=list)
    ttl: Optional[int] = None
    error: str = ""
    ad_flag: bool = False


class DnsPythonClient:
    """Thin async wrapper around dnspython (runs blocking calls in threads, with caching)."""

    def __init__(self, timeout: float, nameservers: List[str], concurrency: int):
        if dns is None:
            raise RuntimeError("The 'dnspython' package is required. Install it with: pip install dnspython")
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = self.resolver.timeout = timeout
        self.resolver.cache = dns.resolver.Cache()
        if nameservers:
            self.resolver.nameservers = nameservers
        self.resolver.use_edns(0, dns.flags.DO, 1232)
        self._sem = asyncio.Semaphore(concurrency)

    def _query(self, name: str, rtype: str) -> DnsAnswer:
        try:
            ans = self.resolver.resolve(name, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return DnsAnswer("nxdomain")
        except dns.resolver.NoNameservers as exc:
            return DnsAnswer("servfail", error=clip(str(exc)))
        except dns.exception.Timeout:
            return DnsAnswer("timeout", error="query timed out")
        except Exception as exc:  # noqa: BLE001
            return DnsAnswer("error", error=f"{exc.__class__.__name__}: {clip(str(exc))}")
        if ans.rrset is None:
            return DnsAnswer("nodata")
        recs: List[str] = []
        for rr in ans:
            if rtype == "TXT":
                recs.append(b"".join(rr.strings).decode("utf-8", "replace"))
            else:
                recs.append(rr.to_text())
        return DnsAnswer("ok", recs, ans.rrset.ttl, ad_flag=bool(ans.response.flags & dns.flags.AD))

    async def query(self, name: str, rtype: str) -> DnsAnswer:
        async with self._sem:
            return await asyncio.to_thread(self._query, name, rtype)


# ----------------------------------------------------------------- pure analysis helpers
def parse_spf(txt_records: List[str]) -> Dict[str, Any]:
    spf = [t for t in txt_records if re.match(r"^v=spf1(\s|$)", t.strip(), re.I)]
    out: Dict[str, Any] = {"records": spf, "count": len(spf), "all": None, "mechanisms": [], "uses_ptr": False}
    if not spf:
        return out
    terms = spf[0].split()[1:]
    for t in terms:
        low = t.lower()
        out["mechanisms"].append(t)
        m = re.match(r"^([+\-~?]?)all$", low)
        if m:
            out["all"] = (m.group(1) or "+") + "all"
        if re.match(r"^[+\-~?]?ptr(:|$)", low):
            out["uses_ptr"] = True
    return out


async def count_spf_lookups(domain: str, fetch_txt: Callable[[str], Awaitable[List[str]]],
                            max_queries: int = 12) -> Tuple[int, bool]:
    """Count DNS-lookup mechanisms recursively (RFC 7208 limit is 10). Returns (count, complete)."""
    seen: set = set()
    budget = [max_queries]
    complete = [True]

    async def walk(dom: str) -> int:
        if dom in seen:
            return 0
        seen.add(dom)
        if budget[0] <= 0:
            complete[0] = False
            return 0
        budget[0] -= 1
        parsed = parse_spf(await fetch_txt(dom))
        if not parsed["records"]:
            return 0
        total = 0
        for term in parsed["mechanisms"]:
            low = term.lower().lstrip("+-~?")
            if low.startswith(("include:", "redirect=")):
                total += 1
                total += await walk(low.split(":", 1)[-1] if low.startswith("include:") else low.split("=", 1)[1])
            elif low.startswith(("a", "mx", "ptr", "exists:")) and not low.startswith("all"):
                total += 1
        return total

    return await walk(domain), complete[0]


def parse_tag_record(text: str) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    for part in text.split(";"):
        k, sep, v = part.strip().partition("=")
        if sep:
            tags[k.strip().lower()] = v.strip()
    return tags


def rsa_bits_from_spki(b64: str) -> Optional[int]:
    """Best-effort RSA modulus size from a base64 SubjectPublicKeyInfo (DKIM p= tag)."""
    try:
        der = base64.b64decode(re.sub(r"\s+", "", b64) + "==", validate=False)

        def read(buf: bytes, i: int) -> Tuple[int, int, int]:
            tag, ln = buf[i], buf[i + 1]
            i += 2
            if ln & 0x80:
                n = ln & 0x7F
                ln = int.from_bytes(buf[i:i + n], "big")
                i += n
            return tag, ln, i

        tag, _ln, i = read(der, 0)                    # SEQUENCE SPKI
        tag, ln, i = read(der, i)                     # SEQUENCE algorithm
        i += ln
        tag, ln, i = read(der, i)                     # BIT STRING
        if tag != 0x03:
            return None
        i += 1                                        # unused-bits byte
        tag, _ln, i = read(der, i)                    # SEQUENCE RSAPublicKey
        tag, ln, i = read(der, i)                     # INTEGER modulus
        if tag != 0x02:
            return None
        modulus = der[i:i + ln].lstrip(b"\x00")
        return len(modulus) * 8
    except (IndexError, ValueError):
        return None


def parse_soa(text: str) -> Dict[str, Any]:
    p = text.split()
    if len(p) < 7:
        return {}
    return {"mname": p[0], "rname": p[1], "serial": int(p[2]), "refresh": int(p[3]),
            "retry": int(p[4]), "expire": int(p[5]), "minimum": int(p[6])}


# ----------------------------------------------------------------- module
async def run(target: NormalizedTarget, ctx: ScanContext) -> ModuleResult:
    res = ModuleResult(NAME)
    started = time.monotonic()
    if target.is_ip:
        res.status = "skipped"
        res.notes.append("Target is an IP address; DNS record analysis does not apply.")
        return res
    client = ctx.shared.get("dns_client") or DnsPythonClient(
        ctx.config.timeout, ctx.config.dns_nameservers, ctx.config.concurrency)
    host = target.host
    comp = host

    # Locate the zone apex by walking up until an SOA is found.
    labels = host.split(".")
    zone, soa_ans = host, DnsAnswer("nodata")
    for i in range(0, max(1, len(labels) - 1)):
        cand = ".".join(labels[i:])
        ans = await client.query(cand, "SOA")
        if ans.status == "ok":
            zone, soa_ans = cand, ans
            break
        if ans.status == "nxdomain":
            soa_ans = ans
            break
    res.data["zone"] = zone

    async def q(name: str, rtype: str) -> Tuple[str, str, DnsAnswer]:
        return name, rtype, await client.query(name, rtype)

    jobs = [q(host, t) for t in ("A", "AAAA", "CNAME", "NS", "TXT", "CAA")]
    jobs += [q(zone, t) for t in ("MX", "NS", "TXT", "CAA", "DNSKEY", "SOA")]
    jobs += [q(f"_dmarc.{zone}", "TXT")]
    results = await asyncio.gather(*jobs)
    answers: Dict[str, DnsAnswer] = {f"{n}|{t}": a for n, t, a in results}

    records: Dict[str, Any] = {}
    errors = []
    for (name, rtype, ans) in results:
        key = rtype if name == host else (f"{rtype}@_dmarc" if name.startswith("_dmarc.") else f"{rtype}@zone")
        if name == zone and zone == host:
            key = rtype
        records[key] = {"name": name, "status": ans.status, "ttl": ans.ttl, "records": ans.records, "error": ans.error}
        if ans.status in ("servfail", "timeout", "error"):
            errors.append(f"{rtype} {name}: {ans.status} {ans.error}".strip())
    res.data["records"] = records
    res.errors.extend(errors)

    if answers[f"{host}|A"].status == "nxdomain":
        res.status = "error"
        res.errors.append("Domain does not exist (NXDOMAIN).")
        res.add(mk(NAME, "Domain does not resolve (NXDOMAIN)", "INFO", "CONFIRMED", comp,
                   "The authoritative servers report that this name does not exist.", "The target is unreachable by name.",
                   "Verify the spelling of the target and that the domain is registered.", category="DNS", kind="informational"))
        return res
    if errors:
        res.status = "partial"

    a_recs, aaaa_recs = answers[f"{host}|A"].records, answers[f"{host}|AAAA"].records
    res.data["addresses"] = {"ipv4": a_recs, "ipv6": aaaa_recs}
    ctx.shared["resolved_ips"] = a_recs + aaaa_recs
    for ip in a_recs + aaaa_recs:
        d = ctx.scope.check_ip(ip)
        if not d.allowed:
            res.add(mk(NAME, "Hostname resolves to a private or reserved address", "INFO", "CONFIRMED", comp,
                       f"{ip} is not a public address ({d.reason}); network modules will refuse to contact it.",
                       "Possible split-horizon DNS or DNS misconfiguration.", "Verify the intended public address.",
                       evidence=[f"{host} -> {ip}"], category="DNS", kind="informational"))
    if a_recs and not aaaa_recs:
        res.add(mk(NAME, "No IPv6 (AAAA) record", "INFO", "CONFIRMED", comp, "The host has IPv4 but no IPv6 address.",
                   "IPv6-only clients cannot reach the site.", "Consider publishing AAAA records.", category="DNS",
                   kind="informational", fp=NOT_VULN))

    # NS / SOA consistency
    ns = answers[f"{zone}|NS"].records
    if ns and len(ns) < 2:
        res.add(mk(NAME, "Only one authoritative nameserver", "LOW", "CONFIRMED", comp,
                   "RFC 2182 recommends at least two nameservers on separate networks.", "A single failure makes the domain unresolvable.",
                   "Add a second nameserver in a different network.", evidence=[f"NS: {ns[0]}"], category="DNS"))
    soa = parse_soa(soa_ans.records[0]) if soa_ans.records else {}
    res.data["soa"] = soa
    if soa and (soa["expire"] < soa["refresh"] + soa["retry"] or soa["refresh"] < soa["retry"]):
        res.add(mk(NAME, "SOA timers look inconsistent", "INFO", "CONFIRMED", comp,
                   "SOA refresh/retry/expire values violate common sanity relationships.", "Secondary servers may behave unexpectedly.",
                   "Review SOA timers.", evidence=[f"refresh={soa['refresh']} retry={soa['retry']} expire={soa['expire']}"],
                   category="DNS", kind="informational"))
    # MX checks
    mx = answers[f"{zone}|MX"].records
    res.data["mx_analysis"] = []
    for rec in mx[:5]:
        parts = rec.split()
        exch = parts[-1].rstrip(".")
        if exch == "":
            res.data["mx_analysis"].append({"exchange": ".", "null_mx": True})
            continue
        cn = await client.query(exch, "CNAME")
        addr = await client.query(exch, "A")
        addr6 = await client.query(exch, "AAAA")
        resolves = bool(addr.records or addr6.records or cn.records)
        res.data["mx_analysis"].append({"exchange": exch, "cname": bool(cn.records), "resolves": resolves})
        if cn.records:
            res.add(mk(NAME, "MX points to a CNAME", "LOW", "CONFIRMED", comp, f"MX host {exch} is an alias.",
                       "RFC 2181 forbids MX targets that are CNAMEs; some mail servers reject delivery.",
                       "Point MX records directly at address records.", evidence=[f"MX {exch} CNAME {cn.records[0]}"], category="Email"))
        if not resolves:
            res.add(mk(NAME, "MX host does not resolve", "LOW", "CONFIRMED", comp, f"{exch} has no address records.",
                       "Mail delivery to this host fails.", "Fix or remove the MX record.", evidence=[f"MX {exch}"], category="Email"))

    # SPF
    zone_txt = answers[f"{zone}|TXT"].records
    spf = parse_spf(zone_txt)
    lookups = None
    if spf["records"]:
        async def fetch_txt(d: str) -> List[str]:
            return (await client.query(d, "TXT")).records
        lookups = await count_spf_lookups(zone, fetch_txt)
    spf["dns_lookups"] = lookups[0] if lookups else None
    spf["lookup_count_complete"] = lookups[1] if lookups else None
    res.data["spf"] = spf
    email_cat = dict(category="Email", owasp=[OWASP_A05])
    if spf["count"] == 0:
        has_mail = bool(mx) and mx[0].split()[-1] != "."
        res.add(mk(NAME, "No SPF record", "LOW" if has_mail else "INFO", "CONFIRMED", comp,
                   "No v=spf1 TXT record was found for the domain.", "Receivers cannot verify which servers may send mail for the domain, easing spoofing.",
                   "Publish an SPF record (use 'v=spf1 -all' if the domain sends no mail).", kind="confirmed",
                   cwe=["CWE-290"], fp=NOT_VULN + " Domains that send no email do not strictly need one.", **email_cat))
    elif spf["count"] > 1:
        res.add(mk(NAME, "Multiple SPF records", "MEDIUM", "CONFIRMED", comp,
                   "More than one v=spf1 record exists; RFC 7208 treats this as a permanent error (permerror).",
                   "SPF evaluation fails and receivers may ignore SPF entirely.", "Merge into a single SPF record.",
                   evidence=[clip(r, 120) for r in spf["records"]], cwe=["CWE-290"], **email_cat))
    else:
        if spf["all"] in ("+all", "?all"):
            res.add(mk(NAME, f"SPF ends with permissive '{spf['all']}'", "MEDIUM", "CONFIRMED", comp,
                       "The record authorises (or does not restrict) any sender.", "Any server can send mail that passes SPF.",
                       "End the record with '-all' (or '~all' during rollout).", evidence=[clip(spf['records'][0], 160)],
                       cwe=["CWE-290"], **email_cat))
        elif spf["all"] is None and not any(m.lower().startswith("redirect=") for m in spf["mechanisms"]):
            res.add(mk(NAME, "SPF has no 'all' mechanism", "LOW", "CONFIRMED", comp, "Unmatched senders get a neutral result.",
                       "Spoofed mail is not rejected.", "Add a terminal '-all' or '~all'.", evidence=[clip(spf['records'][0], 160)], **email_cat))
        if spf["uses_ptr"]:
            res.add(mk(NAME, "SPF uses the deprecated 'ptr' mechanism", "INFO", "CONFIRMED", comp, "RFC 7208 discourages 'ptr'.",
                       "Slow and unreliable evaluation.", "Replace with ip4/ip6/include.", **email_cat))
        if lookups and lookups[0] > 10:
            res.add(mk(NAME, "SPF exceeds the 10-lookup limit", "MEDIUM", "HIGH", comp,
                       f"Recursive evaluation needs about {lookups[0]} DNS lookups (limit 10).", "SPF returns permerror, so legitimate mail may fail checks.",
                       "Flatten includes or remove unused mechanisms.", evidence=[f"lookups={lookups[0]}"], cwe=["CWE-290"],
                       fp="Count is an estimate (budget-limited recursion).", **email_cat))

    # DMARC
    dm_txt = [t for t in answers[f"_dmarc.{zone}|TXT"].records if t.lower().startswith("v=dmarc1")]
    dmarc: Dict[str, Any] = {"records": dm_txt, "count": len(dm_txt)}
    if dm_txt:
        tags = parse_tag_record(dm_txt[0])
        dmarc["tags"] = tags
    res.data["dmarc"] = dmarc
    if not dm_txt:
        res.add(mk(NAME, "No DMARC record", "LOW", "CONFIRMED", comp, "No v=DMARC1 record exists at _dmarc." + zone + ".",
                   "Receivers have no policy for handling spoofed mail and the domain owner gets no abuse reports.",
                   "Publish a DMARC record, starting with p=none and rua reporting, then move to quarantine/reject.",
                   cwe=["CWE-290"], fp=NOT_VULN + " Domains that send no mail are lower risk.", **email_cat))
    elif len(dm_txt) > 1:
        res.add(mk(NAME, "Multiple DMARC records", "MEDIUM", "CONFIRMED", comp, "Multiple DMARC records invalidate the policy.",
                   "Receivers ignore DMARC.", "Keep a single record.", evidence=[clip(r, 120) for r in dm_txt], **email_cat))
    else:
        tags = dmarc["tags"]
        policy = tags.get("p", "").lower()
        if policy == "none":
            res.add(mk(NAME, "DMARC policy is p=none (monitoring only)", "LOW", "CONFIRMED", comp, "Spoofed mail is reported but not blocked.",
                       "No enforcement against spoofing.", "After reviewing reports, move to p=quarantine then p=reject.",
                       evidence=[clip(dm_txt[0], 160)], cwe=["CWE-290"], fp="p=none is a normal first rollout stage.", **email_cat))
        elif policy not in ("quarantine", "reject"):
            res.add(mk(NAME, "DMARC record has no valid policy", "MEDIUM", "CONFIRMED", comp, "The p= tag is missing or invalid.",
                       "Receivers ignore the record.", "Set p=none, quarantine, or reject.", evidence=[clip(dm_txt[0], 160)], **email_cat))
        pct = tags.get("pct")
        if pct and pct.isdigit() and int(pct) < 100 and policy in ("quarantine", "reject"):
            res.add(mk(NAME, f"DMARC applies to only {pct}% of mail", "INFO", "CONFIRMED", comp, "pct < 100 leaves part of the mail stream unprotected.",
                       "Partial enforcement.", "Raise pct to 100 when ready.", evidence=[clip(dm_txt[0], 160)], **email_cat))
        if "rua" not in tags:
            res.add(mk(NAME, "DMARC has no aggregate reporting address", "INFO", "CONFIRMED", comp, "No rua= tag is present.",
                       "The owner gets no visibility into spoofing attempts.", "Add a rua=mailto: address.", evidence=[clip(dm_txt[0], 160)], **email_cat))

    # DKIM (only for explicitly supplied selectors)
    dkim: Dict[str, Any] = {}
    for sel in ctx.config.dkim_selectors:
        if not re.match(r"^[A-Za-z0-9._-]{1,63}$", sel):
            res.errors.append(f"Ignored invalid DKIM selector: {clip(sel, 30)}")
            continue
        ans = await client.query(f"{sel}._domainkey.{zone}", "TXT")
        entry: Dict[str, Any] = {"status": ans.status, "records": [clip(r, 200) for r in ans.records]}
        if ans.records:
            tags = parse_tag_record(ans.records[0])
            entry["tags"] = {k: v for k, v in tags.items() if k != "p"}
            p = tags.get("p", "")
            entry["revoked"] = p == ""
            bits = rsa_bits_from_spki(p) if p and tags.get("k", "rsa").lower() == "rsa" else None
            entry["rsa_bits"] = bits
            if bits and bits < 1024:
                res.add(mk(NAME, f"DKIM key '{clip(sel, 30)}' is weak ({bits}-bit)", "MEDIUM", "HIGH", comp,
                           "RSA keys under 1024 bits can be factored.", "Attackers could forge DKIM signatures.", "Rotate to a 2048-bit key.",
                           evidence=[f"selector={clip(sel, 30)} bits={bits}"], cwe=["CWE-326"], **email_cat))
            elif bits and bits < 2048:
                res.add(mk(NAME, f"DKIM key '{clip(sel, 30)}' is {bits}-bit", "LOW", "HIGH", comp,
                           "1024-bit keys are discouraged; 2048-bit is recommended.", "Reduced long-term resistance to forgery.",
                           "Rotate to a 2048-bit key.", evidence=[f"selector={clip(sel, 30)} bits={bits}"], cwe=["CWE-326"], **email_cat))
        dkim[sel] = entry
    res.data["dkim"] = dkim or {"note": "No selectors supplied (use dkim_selectors in config); DKIM cannot be enumerated."}

    # CAA
    caa = answers[f"{host}|CAA"].records or answers[f"{zone}|CAA"].records
    if not caa:
        res.add(mk(NAME, "No CAA record", "INFO", "CONFIRMED", comp, "No Certification Authority Authorization record limits certificate issuance.",
                   "Any CA may issue certificates for the domain.", "Publish a CAA record naming approved CAs.", category="DNS",
                   cwe=["CWE-295"], kind="informational", fp=NOT_VULN))

    # DNSSEC (presence-based, not full validation)
    dnskey = answers[f"{zone}|DNSKEY"]
    ds = await client.query(zone, "DS")
    status = ("signed (DNSKEY and DS present)" if dnskey.records and ds.records else
              "partial (DNSKEY without DS at parent)" if dnskey.records else
              "not enabled" if dnskey.status in ("ok", "nodata") else "unknown")
    res.data["dnssec"] = {"status": status, "dnskey_count": len(dnskey.records), "ds_count": len(ds.records),
                          "resolver_ad_flag": answers[f"{host}|A"].ad_flag,
                          "note": "Presence check only; chain-of-trust validation depends on the upstream resolver (AD flag)."}
    if dnskey.records and not ds.records:
        res.add(mk(NAME, "DNSSEC keys published without a DS record", "LOW", "MEDIUM", comp,
                   "DNSKEY records exist but no DS was found at the parent.", "The zone is not part of the chain of trust, so signing gives no protection.",
                   "Publish the DS record at the registrar (or remove DNSSEC).", category="DNS", kind="potential",
                   fp="Resolver visibility of DS can vary; verify with the registrar."))
    elif not dnskey.records and dnskey.status in ("ok", "nodata"):
        res.add(mk(NAME, "DNSSEC not enabled", "INFO", "CONFIRMED", comp, "The zone is not signed.", "DNS answers can be forged by on-path attackers without DNSSEC.",
                   "Consider enabling DNSSEC at your DNS provider.", category="DNS", kind="informational", fp=NOT_VULN))

    low_ttl = [(k, v["ttl"]) for k, v in records.items() if v["ttl"] is not None and v["ttl"] < 30 and k in ("A", "AAAA", "NS")]
    if low_ttl:
        res.add(mk(NAME, "Very low DNS TTL", "INFO", "CONFIRMED", comp, "TTL below 30 seconds on key records.", "Increases resolver load and weakens caching.",
                   "Use TTLs of 300 seconds or more unless needed for failover.", evidence=[f"{k}: {t}s" for k, t in low_ttl],
                   category="DNS", kind="informational"))
    res.duration_ms = int((time.monotonic() - started) * 1000)
    return res
