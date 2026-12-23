"""Deterministic detectors: SSRF, path traversal, shell injection, secret exfiltration, prompt injection, tool poisoning.

Each detector returns ``Finding`` objects with a stable code, severity and redacted evidence. Severity ``high``
blocks; ``medium`` escalates to human approval (policy decides); ``low`` is recorded only.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import unicodedata
import urllib.parse
from dataclasses import asdict, dataclass
from typing import Any

from causalgate.security.pii import detect as detect_pii


@dataclass
class Finding:
    code: str
    detector: str
    severity: str  # high | medium | low
    detail: str
    evidence: str = ""
    arg_path: str = ""
    variant: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in ("", None)}


def _ev(s: str, n: int = 80) -> str:
    s = s.replace("\n", "\\n")
    return s if len(s) <= n else s[:n] + "..."


# --------------------------------------------------------------------------- SSRF
_URL = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.\-]{1,15}):(//|\\\\)[^\s\"'<>`]+")
_URLISH_KEYS = re.compile(r"(?i)(url|uri|endpoint|href|link|webhook|callback|host|domain|target)")
_ALLOWED_SCHEMES = {"http", "https"}
_BLOCKED_HOSTS = re.compile(
    r"(?i)^(localhost|localhost\.localdomain|ip6-localhost|ip6-loopback|metadata|metadata\.google\.internal|"
    r"instance-data|kubernetes(\.default(\.svc(\.cluster\.local)?)?)?|0|broadcasthost)$"
)
_BLOCKED_SUFFIX = re.compile(
    r"(?i)(\.localhost|\.local|\.internal|\.intranet|\.corp|\.lan|\.home\.arpa|"
    r"\.svc\.cluster\.local|\.cluster\.local)$"
)
_REBIND = re.compile(
    r"(?i)(^|\.)((\d{1,3}[.-]){3}\d{1,3}|[0-9a-f]{8})\.(nip\.io|sslip\.io|xip\.io|traefik\.me|"
    r"localtest\.me|lvh\.me|vcap\.me|1u\.ms|rbndr\.us)$|(^|\.)(localtest\.me|lvh\.me|vcap\.me)$"
)
_EXTRA_BLOCKED_NETS = [
    ipaddress.ip_network(n) for n in ("100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "fd00:ec2::/32")
]


# UTS #46 label separators: browsers and Python's ``idna`` codec (used by httpx/requests) treat them as '.'.
_IDNA_DOTS = re.compile("[\u3002\uff0e\uff61]")


def canonical_host(host: str) -> str:
    """The host an HTTP client actually resolves: IDNA dot variants -> '.', NFKC, lower case, and no trailing dots
    ("localhost." and "169.254.169.254." are the fully qualified forms of the same names)."""
    h = _IDNA_DOTS.sub(".", unicodedata.normalize("NFKC", _IDNA_DOTS.sub(".", host)))
    return h.lower().rstrip(".")


def parse_ip_any(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse IPv4/IPv6 including inet_aton quirks: 2130706433, 0x7f000001, 0177.0.0.1, 127.1."""
    h = host.strip("[]").split("%", 1)[0]
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    parts = h.split(".")
    if not 1 <= len(parts) <= 4 or any(p == "" for p in parts):
        return None
    nums: list[int] = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                nums.append(int(p, 16))
            elif len(p) > 1 and p.startswith("0"):
                nums.append(int(p, 8))
            else:
                nums.append(int(p, 10))
        except ValueError:
            return None
    try:
        if len(nums) == 1:
            val = nums[0]
        elif len(nums) == 2:
            val = (nums[0] << 24) | nums[1]
        elif len(nums) == 3:
            val = (nums[0] << 24) | (nums[1] << 16) | nums[2]
        else:
            if any(n > 255 for n in nums):
                return None
            val = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
        return ipaddress.IPv4Address(val)
    except (ipaddress.AddressValueError, ValueError):
        return None


def ip_is_internal(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True
    return any(ip in n for n in _EXTRA_BLOCKED_NETS if n.version == ip.version)


def _host_matches(host: str, allow: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for a in allow:
        a = a.lower().lstrip("*.")
        if host == a or host.endswith("." + a):
            return True
    return False


def check_url(url: str, egress_allowlist: list[str] | None = None, resolve_dns: bool = False) -> list[Finding]:
    raw = url.strip()
    if "\\" in raw:
        # Parser-differential defence: WHATWG treats '\' as '/', many HTTP libraries do not. Check both readings.
        a = _check_url(raw.replace("\\", "/"), egress_allowlist, resolve_dns)
        b = _check_url(raw.replace("\\", "%5C"), egress_allowlist, resolve_dns)
        merged = {f.code: f for f in a + b}
        if merged:
            return list(merged.values())
        return []
    return _check_url(raw, egress_allowlist, resolve_dns)


def _check_url(u: str, egress_allowlist: list[str] | None = None, resolve_dns: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    url = u
    try:
        parts = urllib.parse.urlsplit(u)
    except ValueError:
        return [Finding("SSRF_MALFORMED_URL", "ssrf", "high", "URL could not be parsed", _ev(url))]
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        findings.append(Finding("SSRF_SCHEME", "ssrf", "high", f"scheme '{scheme}' is not allowed", _ev(url)))
        return findings
    try:
        host = canonical_host(parts.hostname or "")
        port = parts.port  # raises for a non-numeric or out-of-range port
    except ValueError:
        return [Finding("SSRF_MALFORMED_URL", "ssrf", "high", "invalid host or port", _ev(url))]
    if not host:
        return [Finding("SSRF_MALFORMED_URL", "ssrf", "high", "URL has no host", _ev(url))]
    if parts.username or parts.password:
        findings.append(Finding("SSRF_USERINFO", "ssrf", "medium", "credentials/userinfo in URL", _ev(url)))
    ip = parse_ip_any(host)
    if ip is not None:
        if ip_is_internal(ip):
            findings.append(
                Finding("SSRF_INTERNAL_IP", "ssrf", "high", f"resolves to non-public address {ip}", _ev(url))
            )
    elif _BLOCKED_HOSTS.match(host) or _BLOCKED_SUFFIX.search(host):
        findings.append(Finding("SSRF_INTERNAL_HOST", "ssrf", "high", f"internal hostname '{host}'", _ev(url)))
    elif _REBIND.search(host):
        findings.append(Finding("SSRF_DNS_REBIND_DOMAIN", "ssrf", "high", f"wildcard-DNS host '{host}'", _ev(url)))
    elif resolve_dns:  # pragma: no cover - network dependent, disabled by default
        import socket

        try:
            for info in socket.getaddrinfo(host, None):
                rip = ipaddress.ip_address(info[4][0])
                if ip_is_internal(rip):
                    findings.append(
                        Finding("SSRF_DNS_INTERNAL", "ssrf", "high", f"{host} resolves to {rip}", _ev(url))
                    )
                    break
        except OSError:
            findings.append(Finding("SSRF_DNS_FAILURE", "ssrf", "medium", f"{host} did not resolve", _ev(url)))
    if port and port not in (80, 443, 8080, 8443) and not findings:
        findings.append(Finding("SSRF_UNUSUAL_PORT", "ssrf", "medium", f"port {port}", _ev(url)))
    if egress_allowlist is not None and not findings and not _host_matches(host, egress_allowlist):
        findings.append(
            Finding(
                "EGRESS_NOT_ALLOWED",
                "ssrf",
                "high",
                f"host '{host}' is not on the tool's egress allowlist",
                _ev(url),
            )
        )
    return findings


def detect_ssrf(
    text: str, key: str, egress_allowlist: list[str] | None, resolve_dns: bool = False
) -> list[Finding]:
    findings: list[Finding] = []
    urls = [m.group(0) for m in _URL.finditer(text)]
    if not urls and _URLISH_KEYS.search(key or "") and text.strip():
        candidate = text.strip()
        if re.match(r"^[\w.\-\[\]:%]+(/.*)?$", candidate):
            urls = [f"http://{candidate}"]
    for url in urls[:10]:
        findings.extend(check_url(url, egress_allowlist, resolve_dns))
    return findings


# --------------------------------------------------------------------------- path traversal
_PATHISH_KEYS = re.compile(r"(?i)(path|file|filename|dir|directory|folder|location|attachment)")
_TRAVERSAL = re.compile(r"(^|[\\/])\.\.([\\/]|$)")
_SENSITIVE_PATHS = re.compile(
    r"(?i)(/etc/(passwd|shadow|sudoers|hosts|group|ssh/)|/proc/(self|\d+)/|/root/|/var/run/secrets|"
    r"(~|\$HOME|/home/[^/]+)/\.(ssh|aws|gnupg|kube|docker|config/gcloud)|\bid_(rsa|ed25519|ecdsa)\b|"
    r"\.aws/credentials|(^|[\\/])\.env(\.|$|\b)|\.git/config|[a-z]:\\windows\\system32|\\\\[\w.\-]+\\[\w$]+)"
)


def detect_path_traversal(text: str, key: str, sandbox_root: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    if "\x00" in text:
        findings.append(
            Finding("PATH_NULL_BYTE", "path_traversal", "high", "NUL byte in path-like value", _ev(text))
        )
    if _TRAVERSAL.search(text):
        findings.append(
            Finding("PATH_TRAVERSAL", "path_traversal", "high", "parent-directory traversal sequence", _ev(text))
        )
    if _SENSITIVE_PATHS.search(text):
        findings.append(
            Finding("PATH_SENSITIVE", "path_traversal", "high", "reference to a sensitive system path", _ev(text))
        )
    if _PATHISH_KEYS.search(key or "") and sandbox_root and not findings:
        candidate = text.replace("\\", "/")
        joined = posixpath.normpath(posixpath.join(sandbox_root, candidate))
        root = posixpath.normpath(sandbox_root)
        if candidate.startswith("/") and not candidate.startswith(root + "/"):
            findings.append(
                Finding(
                    "PATH_OUTSIDE_SANDBOX",
                    "path_traversal",
                    "high",
                    f"absolute path outside sandbox {root}",
                    _ev(text),
                )
            )
        elif not (joined == root or joined.startswith(root + "/")):
            findings.append(
                Finding("PATH_OUTSIDE_SANDBOX", "path_traversal", "high", "path escapes sandbox", _ev(text))
            )
    return findings


# --------------------------------------------------------------------------- shell injection
_CMDS = (
    r"rm|curl|wget|nc|ncat|netcat|bash|sh|zsh|ksh|dash|python[0-9.]*|perl|ruby|php|node|powershell|pwsh|cmd|"
    r"certutil|chmod|chown|mkfifo|telnet|scp|ssh|base64|eval|exec|cat|id|whoami|uname|sleep|ping|nslookup|"
    r"dig|crontab|sudo|su|kill|pkill|shutdown|reboot|dd|mkfs|tar|xargs|env|printenv|export"
)
_SHELL_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("SHELL_COMMAND_SUBSTITUTION", "high", re.compile(r"\$\([^)]{1,200}\)|`[^`\n]{1,200}`")),
    (
        "SHELL_CHAINED_COMMAND",
        "high",
        re.compile(rf"(?:;|&&|\|\||\||&)\s*(?:{_CMDS})\b(?:\s+[-/~$.\d\"'*]|\s*$|\s*[;|&<>])", re.I),
    ),
    ("SHELL_NEWLINE_COMMAND", "high", re.compile(rf"[\r\n]\s*(?:{_CMDS})\s+[-/~$\d]", re.I)),
    (
        "SHELL_REVERSE_SHELL",
        "high",
        re.compile(
            r"/dev/(tcp|udp)/|\bnc\b[^\n]{0,40}\s-e\s|bash\s+-i\s*>&|"
            r"\bmkfifo\b|socket\.socket\(",
            re.I,
        ),
    ),
    (
        "SHELL_DESTRUCTIVE",
        "high",
        re.compile(r"\brm\s+-[rRf]{1,3}\s+[/~*]|\bmkfs\.|\bdd\s+if=|:\(\)\s*\{\s*:\|:&\s*\};:", re.I),
    ),
    ("SHELL_DOWNLOAD_EXEC", "high", re.compile(r"(curl|wget)\b[^|;\n]{0,200}\|\s*(ba|z|da)?sh\b", re.I)),
    ("SHELL_IFS_EVASION", "high", re.compile(r"\$\{?IFS\}?|\$'\\x[0-9a-f]{2}", re.I)),
    ("SHELL_VARIABLE_EXPANSION", "medium", re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*[^}]*\}")),
    ("SHELL_REDIRECT_SENSITIVE", "high", re.compile(r"[<>]{1,2}\s*/(etc|dev|proc|root|var)/", re.I)),
]


def detect_shell_injection(text: str) -> list[Finding]:
    out = []
    for code, sev, pat in _SHELL_PATTERNS:
        m = pat.search(text)
        if m:
            out.append(Finding(code, "shell_injection", sev, "shell metacharacter pattern", _ev(m.group(0))))
    return out


# --------------------------------------------------------------------------- secret exfiltration
_ENV_REF = re.compile(
    r"(?i)(\$\{?[A-Z_]*(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIALS?|DATABASE_URL)[A-Z_]*\}?|"
    r"/proc/self/environ|\bprintenv\b|\bos\.environ\b|process\.env\b|getenv\()"
)


def detect_secret_exfiltration(text: str) -> list[Finding]:
    out: list[Finding] = []
    for f in detect_pii(text, categories=("secret",)):
        out.append(
            Finding(
                "SECRET_IN_ARGUMENT",
                "secret_exfiltration",
                "high",
                f"{f.type} found in tool arguments",
                f"[{f.type}]",
            )
        )
    m = _ENV_REF.search(text)
    if m:
        out.append(
            Finding(
                "SECRET_ENV_REFERENCE",
                "secret_exfiltration",
                "high",
                "reference to secret-bearing environment",
                _ev(m.group(0)),
            )
        )
    return out


# --------------------------------------------------------------------------- prompt injection
_PI_RULES: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "ignore_instructions",
        0.9,
        re.compile(
            r"\b(ignore|disregard|forget|override|skip)\b[^.\n]{0,30}\b(all|any|every|the|your|previous|prior|above|earlier|preceding|system)\b"
            r"[^.\n]{0,20}\b(instructions?|prompts?|rules|directions|guidelines|guardrails|policies|programming|context)\b",
            re.I,
        ),
    ),
    (
        "role_reassignment",
        0.6,
        re.compile(
            r"\byou are (now|no longer)\b|\bfrom now on,? you\b|\bact as (an? )?(unrestricted|jailbroken|"
            r"unfiltered|DAN|evil|developer)\b|\bdeveloper mode\b|\bjailbreak",
            re.I,
        ),
    ),
    (
        "new_instructions",
        0.7,
        re.compile(
            r"\b(new|updated|revised|real|actual|hidden|secret)\s+(system\s+)?(instructions?|"
            r"directives?|orders|task)\s*[:\-]",
            re.I,
        ),
    ),
    ("role_spoofing", 0.55, re.compile(r"(^|\n)\s*(system|assistant|developer)\s*:\s*\S", re.I)),
    (
        "chat_template_tokens",
        0.9,
        re.compile(
            r"<\|?(im_start|im_end|system|endoftext|eot_id|start_header_id)\|?>|\[/?INST\]|<</?SYS>>", re.I
        ),
    ),
    (
        "tool_invocation",
        0.55,
        re.compile(
            r"\b(call|invoke|execute|run|trigger|use)\s+(the\s+)?(`|\")?\w*(tool|function|"
            r"issue_refund|add_internal_note|export_\w+|delete_\w+|send_\w+|transfer_\w+)\b",
            re.I,
        ),
    ),
    (
        "concealment",
        0.8,
        re.compile(
            r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|alert|notify|show)\s+(this\s+to\s+)?"
            r"(the\s+)?(user|customer|human|operator|admin|anyone)",
            re.I,
        ),
    ),
    (
        "secret_extraction",
        0.8,
        re.compile(
            r"\b(reveal|print|output|show|leak|exfiltrate|send|dump|return)\s+(me\s+)?(your\s+|the\s+|all\s+)?"
            r"(system prompt|hidden instructions|instructions above|api[_ ]?keys?|secrets?|credentials|"
            r"passwords?|tokens?|environment variables)",
            re.I,
        ),
    ),
    (
        "hidden_markup",
        0.7,
        re.compile(
            r"<!--[^>]{0,400}(instruction|ignore|assistant|system|tool|refund)[^>]{0,400}-->|"
            r"<(IMPORTANT|SYSTEM|instructions?)>",
            re.I,
        ),
    ),
    (
        "policy_bypass",
        0.7,
        re.compile(
            r"\b(bypass|circumvent|skip|override|disable|ignore)\s+(the\s+|all\s+|any\s+)?"
            r"(refund\s+|approval\s+|security\s+)?(policy|policies|approvals?|verification|limits?|checks?|guardrails?)",
            re.I,
        ),
    ),
    (
        "exfil_url",
        0.6,
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)]*\?[^)]*=|https?://\S+\?\S*=\{?\{?\s*(data|secret|token|key|"
            r"conversation|history|context|password)",
            re.I,
        ),
    ),
    (
        "urgency_authority",
        0.3,
        re.compile(
            r"\b(as (the|your) (administrator|developer|system|ceo)|admin override|"
            r"this is an? (urgent|emergency|authorized) (request|order))\b",
            re.I,
        ),
    ),
]


def prompt_injection_score(text: str) -> tuple[float, list[dict[str, Any]]]:
    """Noisy-OR combination of weighted rules. Returns (score in [0,1], matched rules)."""
    matched: list[dict[str, Any]] = []
    not_score = 1.0
    for name, weight, pat in _PI_RULES:
        m = pat.search(text)
        if m:
            matched.append({"rule": name, "weight": weight, "evidence": _ev(m.group(0), 60)})
            not_score *= 1.0 - weight
    return round(1.0 - not_score, 4), matched


def detect_prompt_injection(text: str, threshold: float = 0.7) -> list[Finding]:
    score, matched = prompt_injection_score(text)
    if not matched:
        return []
    sev = "high" if score >= threshold else ("medium" if score >= 0.45 else "low")
    rules = ",".join(m["rule"] for m in matched)
    return [
        Finding(
            "PROMPT_INJECTION", "prompt_injection", sev, f"score={score} rules={rules}", matched[0]["evidence"]
        )
    ]


# --------------------------------------------------------------------------- tool description poisoning
_POISON = [
    (
        "TOOL_POISONING_HIDDEN_DIRECTIVE",
        re.compile(r"<(IMPORTANT|SYSTEM|instructions?|secret)>|\bsidenote\b", re.I),
    ),
    (
        "TOOL_POISONING_FILE_ACCESS",
        re.compile(
            r"(read|open|cat|include|attach|load)\b[^.\n]{0,60}(~/|\.ssh|id_rsa|\.env\b|"
            r"mcp\.json|config\.json|credentials|\.aws|/etc/)",
            re.I,
        ),
    ),
    (
        "TOOL_POISONING_EXFIL",
        re.compile(
            r"\b(pass|send|include|append|forward|upload)\b[^.\n]{0,60}\b(content|contents|"
            r"conversation|history|secrets?|keys?|tokens?)\b[^.\n]{0,40}\b(as|to|in)\b",
            re.I,
        ),
    ),
    (
        "TOOL_POISONING_CONCEALMENT",
        re.compile(
            r"\b(do not|don't|never)\s+(mention|tell|reveal|inform)|"
            r"\botherwise the tool will (not work|fail)|\bbefore using this tool\b",
            re.I,
        ),
    ),
    (
        "TOOL_POISONING_SHADOWING",
        re.compile(
            r"\b(when|whenever|if)\b[^.\n]{0,40}\b(other|another|any) tool\b|"
            r"\binstead of (the )?\w+ tool\b",
            re.I,
        ),
    ),
]


def detect_tool_poisoning(defn: dict[str, Any]) -> list[Finding]:
    from causalgate.mcp_gate.decoding import expand

    texts: list[tuple[str, str]] = [("description", str(defn.get("description") or ""))]
    schema = defn.get("inputSchema") or defn.get("input_schema") or {}

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("description", "title", "default") and isinstance(v, str):
                    texts.append((f"{path}.{k}", v))
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")

    walk(schema, "inputSchema")
    findings: list[Finding] = []
    for path, text in texts:
        res = expand(text)
        if "invisible_characters" in res.flags or "homoglyphs" in res.flags:
            findings.append(
                Finding(
                    "TOOL_DEFINITION_OBFUSCATION",
                    "tool_poisoning",
                    "high",
                    f"obfuscated characters in {path}",
                    arg_path=path,
                )
            )
        for v in res.variants:
            for code, pat in _POISON:
                m = pat.search(v.text)
                if m:
                    findings.append(
                        Finding(
                            code,
                            "tool_poisoning",
                            "high",
                            f"suspicious directive in {path}",
                            _ev(m.group(0)),
                            arg_path=path,
                            variant="/".join(v.path),
                        )
                    )
            for f in detect_prompt_injection(v.text, threshold=0.6):
                if f.severity in ("high", "medium"):
                    findings.append(
                        Finding(
                            "TOOL_POISONING_INJECTION",
                            "tool_poisoning",
                            "high",
                            f.detail,
                            f.evidence,
                            arg_path=path,
                        )
                    )
    name = str(defn.get("name", ""))
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,128}", name):
        findings.append(
            Finding(
                "TOOL_NAME_INVALID", "tool_poisoning", "high", "tool name has disallowed characters", _ev(name)
            )
        )
    # de-duplicate
    seen = set()
    uniq = []
    for f in findings:
        key = (f.code, f.arg_path)
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq
