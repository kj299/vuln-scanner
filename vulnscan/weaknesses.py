"""Weakness classes to hunt for, with how often each is exploited in the wild.

`KEV` counts the CVEs that CISA added to its Known Exploited Vulnerabilities
catalog in the 12 months to KEV_AS_OF and that carry one of the class's CWE ids.
It orders the work: classes attackers use most are hunted first. Refresh it with
scripts/kev_counts.py. The guides are prompts for the hunter, not detection rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

KEV_AS_OF = "2026-12-31"
KEV_SOURCE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
KEV = {
    "missing authentication": 58, "memory corruption": 36, "command injection": 35,
    "code injection": 30, "path traversal": 27, "missing authorization": 26,
    "unsafe deserialization": 18, "server-side request forgery": 16, "SQL injection": 14,
    "use after free": 14, "unrestricted file upload": 10, "cross-site scripting": 8,
    "cryptographic failure": 6, "information exposure": 6, "hardcoded credentials": 5,
    "race condition": 3, "XML external entity": 2, "cross-site request forgery": 2,
    "open redirect": 2, "security misconfiguration": 1, "mass assignment": 1,
    "denial of service": 1,
}

NATIVE = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm", ".rs", ".go",
                    ".zig", ".asm", ".s"})
WEB = frozenset({".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".php",
                 ".phtml", ".rb", ".erb", ".java", ".kt", ".scala", ".groovy", ".go", ".cs",
                 ".cshtml", ".html", ".htm", ".ejs", ".hbs", ".jinja", ".j2", ".twig"})


@dataclass(frozen=True)
class Weakness:
    name: str
    cwes: tuple[str, ...]  # most specific first
    guide: str
    aliases: tuple[str, ...] = ()
    only: frozenset[str] = frozenset()  # file extensions it applies to; empty means any

    @property
    def kev(self) -> int:
        return KEV.get(self.name, 0)

    @property
    def cwe(self) -> str:
        return self.cwes[0]


def _w(name, cwes, guide, aliases=(), only=frozenset()):
    return Weakness(name, tuple(f"CWE-{n}" for n in cwes), " ".join(guide.split()), aliases, only)


CATALOG = [
    _w("command injection", (78, 77, 88), """
       Find every place a process is started (shell calls, exec and spawn helpers,
       backticks, build or deploy scripts) and trace each argument back to its origin.
       It is a flaw when outside input reaches a shell string, or reaches an argument
       list where it can begin with a dash and be read as an option. Quoting helpers
       and allowlists stop the first case only; check the second separately.""",
       ("os command injection", "shell injection", "argument injection")),
    _w("code injection", (94, 95, 1336, 917, 98), """
       Look for input that is evaluated: eval and exec, dynamic imports and includes,
       template engines given a template built from input (not just values), expression
       languages (SpEL, OGNL, EL), script engines and reflection that picks a class or
       method by name. A sandbox or a filter on the string is rarely sufficient; say
       exactly what stops an attacker-chosen expression, or that nothing does.""",
       ("template injection", "ssti", "eval injection", "expression injection",
        "file inclusion", "remote code execution")),
    _w("missing authentication", (306, 287, 288, 290, 1390), """
       List every way in (routes, RPC methods, message consumers, admin and debug
       endpoints, CLI or socket commands) and, for each, find the code that establishes
       who is calling. Report entry points that reach a sensitive action with no check,
       checks that an alternate path skips (a second route, another HTTP method, a
       trailing slash, a header that is trusted), comparisons that can be satisfied
       without the secret, and defaults that leave the check off. Then look at whether
       each handler also checks that this caller may act on this object.""",
       ("authentication bypass", "broken authentication", "improper authentication",
        "unauthenticated", "auth bypass", "missing auth")),
    _w("missing authorization", (862, 863, 639, 284, 269), """
       For each handler that reads or changes data, find where it checks that the
       authenticated caller owns the object or holds the role. Report identifiers taken
       from the request and used without an ownership check, role checks done only in
       the UI or only on some methods, and actions that let a user raise their own
       privileges.""",
       ("broken access control", "access control", "insecure direct object reference",
        "idor", "privilege escalation", "authorization bypass")),
    _w("unsafe deserialization", (502,), """
       Find every decoder that can build arbitrary objects (pickle, marshal, Java
       serialization, XMLDecoder, XStream, PHP unserialize, Ruby Marshal, YAML loaders
       that are not the safe variant, JSON libraries with type information enabled,
       .NET BinaryFormatter) and decide whether its bytes can come from outside:
       request bodies, cookies, caches, queues, files users can upload. Signing only
       helps if the key is secret and the check happens before decoding.""",
       ("insecure deserialization", "deserialization of untrusted data", "deserialization")),
    _w("path traversal", (22, 23, 36, 73, 59), """
       Follow every file name or path that comes from outside into open, read, write,
       delete, include, send-file and archive extraction calls. Joining onto a base
       directory does not contain it: check for a canonicalise-then-compare against the
       base, and that it happens after decoding. Cover absolute paths, dot-dot segments,
       symlinks, and archive entries whose names escape the target directory.""",
       ("directory traversal", "arbitrary file read", "arbitrary file write", "zip slip",
        "local file inclusion", "lfi")),
    _w("server-side request forgery", (918,), """
       Find outbound requests (HTTP clients, URL openers, webhooks, importers, image or
       PDF fetchers) whose host, scheme or full URL comes from outside. Report them
       unless the destination is pinned to an allowlist that is checked after
       redirects and DNS resolution; also note schemes such as file:// that turn the
       fetch into a local file read, and reachable cloud metadata addresses.""",
       ("ssrf", "request forgery")),
    _w("SQL injection", (89, 943, 90), """
       Find queries built with string formatting, concatenation or interpolation, and
       ORM escape hatches (raw, extra, text). Placeholders for values are safe;
       identifiers, ORDER BY and LIMIT fragments built from input are not. Apply the
       same reasoning to NoSQL query objects and LDAP filters built from input.""",
       ("sqli", "nosql injection", "ldap injection", "query injection")),
    _w("memory corruption", (787, 119, 120, 121, 122, 125, 190, 191, 134), """
       For each buffer, work out its size and every length used to write or read it.
       Report copies whose length comes from input or from the source instead of the
       destination, size arithmetic that can overflow or go negative before an
       allocation or bounds check, off-by-one terminators, unchecked indexes, and
       format strings that are not literals. State the input that makes the length
       wrong.""",
       ("buffer overflow", "out-of-bounds", "out of bounds", "integer overflow",
        "heap overflow", "stack overflow", "format string", "memory safety"), NATIVE),
    _w("use after free", (416, 415, 843, 908), """
       Track the lifetime of each allocated object: who owns it, every path that
       frees it, and every pointer or handle that can outlive that. Report use after
       an error path or callback freed the object, double frees, objects reinterpreted
       as another type, and memory read before it is initialised.""",
       ("double free", "type confusion", "dangling pointer", "uninitialized memory"), NATIVE),
    _w("unrestricted file upload", (434,), """
       Find where uploaded or imported files are stored. Report uploads whose name,
       extension or destination the client controls and that land somewhere the server
       will execute, interpret or serve with a dangerous content type. Checking the
       declared content type or a client-side extension is not a restriction.""",
       ("file upload", "arbitrary file upload"), WEB),
    _w("cross-site scripting", (79, 80), """
       Follow request data and stored user content into HTML, attributes, script
       blocks and URLs. Report output that bypasses the template engine's escaping
       (raw and safe filters, innerHTML, string-built HTML) or is escaped for the wrong
       context, and responses that reflect input with an HTML content type.""",
       ("xss", "html injection"), WEB),
    _w("hardcoded credentials", (798, 259, 321, 1391), """
       Look for passwords, API keys, signing keys and tokens written into source or
       default configuration, and for default accounts that work unless changed. Report
       ones that protect something real in a deployed build; ignore obvious
       placeholders and test fixtures.""",
       ("hardcoded secret", "hard-coded", "hardcoded password", "default credentials",
        "embedded credential")),
    _w("cryptographic failure", (327, 328, 330, 338, 347, 295, 916), """
       Check how secrets, tokens and signatures are made and verified. Report tokens
       or identifiers from a predictable generator, passwords hashed without a slow
       salted function, signatures or certificates that are not verified (or whose
       algorithm the attacker may choose), comparisons of secrets that are not
       constant-time, and broken ciphers or modes protecting real data.""",
       ("weak cryptography", "weak hash", "insecure randomness", "predictable token",
        "certificate validation", "signature verification", "jwt", "weak random")),
    _w("XML external entity", (611, 776), """
       Find XML parsers fed outside input and check whether external entities and
       DTDs are disabled on that parser instance. Defaults differ by library and
       version, so cite the configuration, not the library name.""",
       ("xxe", "xml injection")),
    _w("information exposure", (200, 209, 532), """
       Look for secrets, personal data or internals leaving the system: stack traces
       and debug pages returned to clients, credentials in logs or URLs, and endpoints
       that return more fields than the caller may see.""",
       ("information disclosure", "sensitive data exposure", "data leak")),
    _w("cross-site request forgery", (352,), """
       For state-changing requests authenticated by cookies, check for an anti-forgery
       token or a same-site guarantee. Report handlers exempted from the framework's
       protection and state changes reachable by GET.""",
       ("csrf", "xsrf"), WEB),
    _w("open redirect", (601,), """
       Find redirects whose target comes from the request. Report them unless the
       target is restricted to local paths or an allowlist, checking tricks such as
       protocol-relative URLs and backslashes.""",
       ("unvalidated redirect",), WEB),
    _w("race condition", (362, 367, 377), """
       Look for a check followed by a use that another request or process can get
       between: existence or permission checks before opening a file, predictable
       temporary files, balance or quota checks outside a transaction.""",
       ("toctou", "time-of-check", "insecure temporary file")),
    _w("security misconfiguration", (16, 489, 942, 1188), """
       Check shipped defaults: debug modes, permissive CORS, listening on all
       interfaces without need, disabled TLS verification, and sample accounts. Report
       ones that are on in the configuration a deployment would use.""",
       ("misconfiguration", "debug mode", "cors", "insecure default")),
    _w("mass assignment", (915, 1321), """
       Find request bodies copied wholesale into models, options or objects. Report
       cases where a caller can set fields they should not (role, owner, price), and,
       in JavaScript, merges that let a crafted key change object prototypes.""",
       ("prototype pollution", "overposting")),
    _w("denial of service", (400, 770, 1333, 674), """
       Report only cheap requests that cost the server disproportionately: regular
       expressions with catastrophic backtracking on input, unbounded allocation or
       recursion driven by a length in the request, and decompression without limits.""",
       ("redos", "resource exhaustion", "dos")),
]
BY_NAME = {w.name.lower(): w for w in CATALOG}


def find(text: str) -> Weakness | None:
    """The catalog entry that free text (an agent's attack class, a CWE id) refers to."""
    low = " ".join(text.lower().replace("_", " ").split())
    if low in BY_NAME:
        return BY_NAME[low]
    for number in re.findall(r"cwe-(\d+)", low):
        for weakness in CATALOG:
            if f"CWE-{number}" in weakness.cwes:
                return weakness
    best, best_length = None, 0
    for weakness in CATALOG:  # the longest name or alias contained in the text wins
        for phrase in (weakness.name.lower(), *weakness.aliases):
            if len(phrase) > best_length and re.search(rf"\b{re.escape(phrase)}\b", low):
                best, best_length = weakness, len(phrase)
    return best


def applicable(extensions: set[str]) -> list[Weakness]:
    """Classes worth hunting in a repository with these file types, most exploited first."""
    fits = [w for w in CATALOG if not w.only or w.only & extensions]
    return sorted(fits, key=lambda w: -w.kev)


def normalise_cwe(stated: str, attack_class: str) -> str:
    """A well-formed CWE id: the one the agent gave, else the catalog's for its class."""
    if match := re.search(r"cwe[-_ ]?(\d{1,5})", stated, re.IGNORECASE):
        return f"CWE-{int(match.group(1))}"
    weakness = find(attack_class)
    return weakness.cwe if weakness else ""
