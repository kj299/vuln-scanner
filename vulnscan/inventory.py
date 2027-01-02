"""A cheap pattern scan that lists where dangerous operations and entry points are.

Its hits are leads, not findings: they tell the agents where to start and give the
scan a floor that does not depend on a model noticing a file. The patterns run in a
child process with a time limit, because they read files an attacker may have written.

The top of this file uses only the standard library: the child runs it as a script.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import PurePosixPath

TIMEOUT = 120
WIDTH = 300  # characters of a line that are matched and kept
PER_FILE = 20  # hits kept per weakness class and file
TEST_PARTS = {"test", "tests", "testing", "spec", "specs", "__tests__", "testdata", "fixtures",
              "mocks", "e2e"}
PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
PHP = (".php", ".phtml")
JAVA = (".java", ".kt", ".scala", ".groovy")
RUBY = (".rb", ".erb", ".rake")
GO = (".go",)
C = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm")
RUST = (".rs",)
CS = (".cs", ".cshtml")
SHELL = (".sh", ".bash")
PS = (".ps1", ".psm1")
MARKUP = (".html", ".htm", ".ejs", ".hbs", ".jinja", ".j2", ".twig", ".erb", ".vue", ".svelte",
          ".cshtml", ".phtml")
CONFIG = (".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml", ".json",
          ".psd1")
# Patterns for CODE apply to every language in it. PowerShell is left out because its syntax trips
# them (`where { $_.Name }` reads as SQL built from a variable), so it has patterns of its own.
CODE = tuple(dict.fromkeys(PY + JS + PHP + JAVA + RUBY + GO + C + RUST + CS + SHELL))
ANY = CODE + PS + MARKUP + CONFIG
PS_LINE = r"^(?![\s\ufeff]*#)"  # a PowerShell line that is not a comment

# (weakness class, what the hit is, file extensions, patterns that must all match a line)
PATTERNS = [
    ("command injection", "process start", PY,
     [r"\bos\.(system|popen|exec[lv]p?e?|spawn[lv]p?e?)\s*\(|\bsubprocess\.\w+\s*\(|shell\s*=\s*True"
      r"|\bcommands\.get\w*\s*\(|\bpty\.spawn\s*\("]),
    ("command injection", "process start", JS,
     [r"child_process|\b(execSync|spawnSync|execFileSync|execFile|spawn)\s*\(|\bshelljs\b|\bexeca\b"]),
    ("command injection", "process start", PHP,
     [r"(?<![\w>$])(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`]*\$"]),
    ("command injection", "process start", JAVA, [r"getRuntime\(\)\s*\.exec|ProcessBuilder"]),
    ("command injection", "process start", GO, [r"\bexec\.Command(Context)?\s*\("]),
    ("command injection", "process start", RUBY,
     [r"\bOpen3\.|\bIO\.popen|(?<![\w.])(system|exec|spawn)\s*[\( \"']|%x[\{\(\[]|`[^`]*#\{"]),
    ("command injection", "process start", C,
     [r"(?<![\w.>])(system|popen|execl|execlp|execle|execv|execvp|execve|posix_spawn)\s*\("]),
    ("command injection", "process start", CS, [r"Process\.Start|ProcessStartInfo"]),
    ("command injection", "process start", RUST, [r"Command::new\s*\("]),
    ("command injection", "evaluated shell text", SHELL, [r"\beval\b|\bsh\s+-c\b|\bbash\s+-c\b"]),

    ("code injection", "evaluated input", PY,
     [r"(?<![\w.])(eval|exec|compile|__import__)\s*\(|importlib\.import_module\s*\("
      r"|render_template_string\s*\(|\bTemplate\s*\(|from_string\s*\(|\bgetattr\s*\([^,]+,\s*[a-z]"]),
    ("code injection", "evaluated input", JS,
     [r"(?<![\w.])eval\s*\(|new\s+Function\s*\(|\bvm\.(runIn\w+|Script)\b|setTimeout\s*\(\s*[\"'`]"
      r"|\brequire\s*\(\s*[a-zA-Z_$][\w$.]*\s*\)"]),
    ("code injection", "evaluated input", PHP,
     [r"(?<![\w>$])(eval|assert|create_function|call_user_func(_array)?)\s*\("
      r"|\b(include|require)(_once)?\b[\s(]*[^;]*\$"]),
    ("code injection", "evaluated input", JAVA,
     [r"ScriptEngine|SpelExpressionParser|\bOgnl\b|parseExpression\s*\(|Class\.forName\s*\("
      r"|GroovyShell|MVEL\.|ELProcessor"]),
    ("code injection", "evaluated input", RUBY,
     [r"(?<![\w.])(eval|instance_eval|class_eval|module_eval)\b|\.(send|public_send)\s*\("
      r"|\.constantize\b|ERB\.new"]),
    ("code injection", "evaluated input", CS, [r"CSharpScript|Assembly\.Load|Activator\.CreateInstance"]),

    ("unsafe deserialization", "object decoder", PY,
     [r"\b(pickle|cPickle|_pickle|dill|cloudpickle|marshal|shelve)\.(loads?|Unpickler|open)\b"
      r"|\byaml\.(load|load_all|unsafe_load|full_load)\s*\(|jsonpickle\.decode|\btorch\.load\s*\("
      r"|\bjoblib\.load\s*\(|allow_pickle\s*=\s*True"]),
    ("unsafe deserialization", "object decoder", JAVA,
     [r"ObjectInputStream|\.readObject\s*\(|XMLDecoder|XStream|enableDefaultTyping|JsonTypeInfo"
      r"|new\s+Yaml\s*\(|readUnshared|Kryo\b|HessianInput"]),
    ("unsafe deserialization", "object decoder", PHP, [r"(?<![\w>$])unserialize\s*\(|phar://"]),
    ("unsafe deserialization", "object decoder", RUBY,
     [r"Marshal\.(load|restore)|YAML\.(load|unsafe_load)\b|Oj\.(load|object_load)"]),
    ("unsafe deserialization", "object decoder", JS,
     [r"node-serialize|\.unserialize\s*\(|serialize-javascript|funcster|cryo\.parse"]),
    ("unsafe deserialization", "object decoder", CS,
     [r"BinaryFormatter|LosFormatter|NetDataContractSerializer|ObjectStateFormatter"
      r"|TypeNameHandling\.(All|Auto|Objects|Arrays)|JavaScriptSerializer|SoapFormatter"]),
    ("unsafe deserialization", "object decoder", GO, [r"\bgob\.NewDecoder\s*\("]),

    ("path traversal", "file access", PY,
     [r"(?<![\w.])open\s*\(\s*(?![\"'])|\bsend_file\s*\(|send_from_directory\s*\(|\.extractall\s*\("
      r"|\bos\.(remove|unlink|rename|rmdir|makedirs|listdir)\s*\(|\bshutil\.\w+\s*\(|FileResponse\s*\("
      r"|\.(read|write)_(text|bytes)\s*\("]),
    ("path traversal", "file access", JS,
     [r"\bfs(Promises|\.promises)?\.\w+\s*\(|\.sendFile\s*\(|\.download\s*\(|createReadStream\s*\("
      r"|createWriteStream\s*\(|path\.(join|resolve)\s*\([^)]*\b(req|request|params|query|body)\b"]),
    ("path traversal", "file access", PHP,
     [r"(?<![\w>$])(fopen|file|file_get_contents|file_put_contents|readfile|unlink|copy|rename"
      r"|move_uploaded_file|scandir|opendir)\s*\(", r"\$"]),
    ("path traversal", "file access", JAVA,
     [r"new\s+File\s*\(|Paths\.get\s*\(|File(Input|Output)Stream\s*\(|Files\.\w+\s*\(|ZipEntry"
      r"|FileReader\s*\(|FileWriter\s*\(|getResourceAsStream\s*\("]),
    ("path traversal", "file access", GO,
     [r"\bos\.(Open|OpenFile|ReadFile|WriteFile|Remove|RemoveAll|Create|Mkdir\w*)\s*\("
      r"|\bioutil\.(ReadFile|WriteFile)\s*\(|http\.ServeFile\s*\(|filepath\.Join\s*\("]),
    ("path traversal", "file access", RUBY,
     [r"\bFile\.(open|read|write|delete|new|binread)\b|\bsend_file\b|\bIO\.(read|binread)\b"]),
    ("path traversal", "file access", C, [r"(?<![\w.>])(fopen|open|openat|unlink|rename|remove)\s*\("]),
    ("path traversal", "file access", CS,
     [r"\bFile\.(Open|Read|Write|Delete|Copy|Move)\w*\s*\(|FileStream\s*\(|Path\.Combine\s*\("]),

    ("server-side request forgery", "outbound request", PY,
     [r"\brequests\.\w+\s*\(|\burlopen\s*\(|\bhttpx2?\.\w+\s*\(|aiohttp\.ClientSession|\bpycurl\b"
      r"|urllib3\.\w+\s*\(|\bhttp\.client\.|\.urlretrieve\s*\("]),
    ("server-side request forgery", "outbound request", JS,
     [r"(?<![\w.])fetch\s*\(|\baxios\b|\bhttps?\.(get|request)\s*\(|\bgot\s*\(|\bgot\.\w+\s*\("
      r"|\bsuperagent\b|node-fetch|\bundici\b|XMLHttpRequest"]),
    ("server-side request forgery", "outbound request", PHP,
     [r"\bcurl_(init|setopt|exec)\s*\(|\bfsockopen\s*\(|file_get_contents\s*\(\s*\$|\bGuzzle"]),
    ("server-side request forgery", "outbound request", JAVA,
     [r"new\s+URL\s*\(|openConnection\s*\(|openStream\s*\(|HttpClient|RestTemplate|WebClient"
      r"|OkHttpClient|HttpURLConnection"]),
    ("server-side request forgery", "outbound request", GO,
     [r"\bhttp\.(Get|Post|Head|PostForm|NewRequest\w*)\s*\(|\.Do\s*\(\s*req"]),
    ("server-side request forgery", "outbound request", RUBY,
     [r"Net::HTTP|open-uri|URI\.open|\bHTTParty\b|\bFaraday\b|\bRestClient\b|\bTyphoeus\b"]),
    ("server-side request forgery", "outbound request", CS,
     [r"HttpClient|WebClient|WebRequest\.Create|RestClient"]),

    ("SQL injection", "query built from text", CODE,
     [r"(?i)\b(select\s|insert\s+into\s|update\s+\w+\s+set\s|delete\s+from\s|\bwhere\s)",
      r"%s|%d|%\(|[\"'`]\s*\+|\+\s*[\"'`]|\.format\s*\(|\$\{|#\{|\{\w*\}|\$\w|\bf[\"']|\|\||\. *\$"]),
    ("SQL injection", "raw query call", CODE,
     [r"\.(raw|extra|executescript|rawQuery|execSQL|createNativeQuery|createQuery|queryRaw\w*"
      r"|executeRaw\w*|find_by_sql|from_sql|FromSqlRaw|ExecuteSqlRaw|Exec|Query|QueryRow)\s*\(",
      r"\+|%|format|\$\{|#\{|\bf[\"']|Sprintf"]),

    ("missing authentication", "entry point", PY,
     [r"@\w+\.(route|get|post|put|delete|patch|websocket|api_route)\s*\(|\bdef\s+do_[A-Z]+\s*\("
      r"|\b(re_)?path\s*\(\s*r?[\"']|\burl\s*\(\s*r?[\"']\^|add_url_rule\s*\(|add_api_route\s*\("
      r"|csrf_exempt|AllowAny|login_exempt|_classes\s*=\s*[\[(]\s*[\])]"]),
    ("missing authentication", "entry point", JS,
     [r"\b(app|router|server|api|route|fastify)\.(get|post|put|delete|patch|all|use|route)\s*\("
      r"|@(Get|Post|Put|Delete|Patch|All)\s*\(|export\s+(default\s+)?(async\s+)?function\s+"
      r"(GET|POST|PUT|DELETE|PATCH|handler)\b|createServer\s*\("]),
    ("missing authentication", "entry point", JAVA,
     [r"@(Get|Post|Put|Delete|Patch|Request)Mapping|@(GET|POST|PUT|DELETE|Path)\b|permitAll"
      r"|extends\s+HttpServlet|anonymous\s*\(\)|@WebServlet|antMatchers|requestMatchers"]),
    ("missing authentication", "entry point", PHP,
     [r"Route::\w+\s*\(|\$_(GET|POST|REQUEST|COOKIE|SERVER)\b|->(get|post|put|delete|any)\s*\(\s*[\"']/"]),
    ("missing authentication", "entry point", GO,
     [r"\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Any|Group)\s*\(\s*\"|ListenAndServe"]),
    ("missing authentication", "entry point", RUBY,
     [r"^\s*(get|post|put|patch|delete|resources?|match|root|mount)\s+[\"':]|skip_before_action"
      r"|skip_forgery_protection"]),
    ("missing authentication", "entry point", CS,
     [r"\[(Http(Get|Post|Put|Delete|Patch)|Route|AllowAnonymous)\b|\.Map(Get|Post|Put|Delete)\s*\("]),
    ("missing authentication", "entry point", C + RUST,
     [r"(?<![\w.>])(accept|recv|recvfrom|recvmsg)\s*\(|\.route\s*\(\s*\"|#\[(get|post|put|delete)\("]),

    ("memory corruption", "unchecked copy or size", C,
     [r"(?<![\w.>])(strcpy|strcat|sprintf|vsprintf|gets|scanf|sscanf|fscanf|memcpy|memmove|strncpy"
      r"|strncat|alloca|realloc|read|recv|wcscpy|stpcpy|bcopy)\s*\("]),
    ("memory corruption", "unsafe block", RUST,
     [r"\bunsafe\b|get_unchecked|from_raw_parts|\btransmute\b|set_len\s*\("]),
    ("memory corruption", "unsafe pointer", GO, [r"\bunsafe\.\w+"]),
    ("use after free", "release of memory", C, [r"(?<![\w.>])(free|kfree|g_free)\s*\(|\bdelete(\[\])?\s"]),

    ("unrestricted file upload", "upload handling", CODE,
     [r"request\.files|\.files\[|\$_FILES|move_uploaded_file|MultipartFile|FormFile\s*\(|IFormFile"
      r"|\bmulter\b|formidable|busboy|UploadFile\b|FileUpload|\.save\s*\(\s*os\.path|ActiveStorage"]),

    ("cross-site scripting", "unescaped output", JS + MARKUP + PY + PHP + RUBY + JAVA + CS,
     [r"innerHTML|outerHTML|document\.write\s*\(|dangerouslySetInnerHTML|v-html|\|\s*safe\b"
      r"|mark_safe\s*\(|\bMarkup\s*\(|\.html_safe\b|(?<![\w.])raw\s*\(|<%-|\{\{\{|\{!!"
      r"|bypassSecurityTrust|insertAdjacentHTML|Html\.Raw\s*\(|autoescape\s*(=\s*False|false|off)"
      r"|<\?=\s*\$|\becho\s+\$_"]),

    ("hardcoded credentials", "possible embedded secret", ANY,
     [r"(?i)(password|passwd|pwd|secret|api_?key|apikey|token|private_?key|auth)\w{0,20}[\"']?\s*"
      r"[:=]\s*[\"'][^\"'\s$<{]{8,}[\"']|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----"
      r"|\bghp_[A-Za-z0-9]{30,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}"]),

    ("cryptographic failure", "weak or disabled protection", CODE + CONFIG,
     [r"(?i)\b(md5|sha1)\b\s*\(|hashlib\.(md5|sha1)|MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-?1)"
      r"|\b(DES|RC4|Blowfish)\b|/ECB/|MODE_ECB|verify\s*=\s*False|rejectUnauthorized\s*:\s*false"
      r"|InsecureSkipVerify\s*:\s*true|CERT_NONE|check_hostname\s*=\s*False|VERIFY_NONE"
      r"|[\"']none[\"']|verify_signature[\"']?\s*:\s*False|TrustAll|ALLOW_ALL_HOSTNAME_VERIFIER"]),
    ("cryptographic failure", "predictable random value", CODE,
     [r"\brandom\.(random|randint|choice|choices|randrange|getrandbits)\s*\(|Math\.random\s*\("
      r"|(?<![\w.>])(rand|mt_rand|srand|lcg_value|uniqid)\s*\(|new\s+Random\s*\(|math/rand"]),

    ("XML external entity", "XML parser", CODE,
     [r"etree\.(parse|fromstring|XML|iterparse)\s*\(|xml\.(dom|sax)\b|minidom\.parse|XMLParser\s*\("
      r"|DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|SAXBuilder|XmlDocument"
      r"|XmlTextReader|XmlReader\.Create|simplexml_load|DOMDocument|LIBXML_NOENT|Nokogiri::XML"
      r"|xml2js|libxmljs|xmlReadMemory|xmlParse(Doc|File|Memory)"]),

    ("open redirect", "redirect", CODE,
     [r"(?<![\w])redirect\s*\(|sendRedirect\s*\(|RedirectResponse\s*\(|http\.Redirect\s*\("
      r"|header\s*\(\s*[\"']Location|redirect_to\b|window\.location\s*=|location\.href\s*="]),

    ("cross-site request forgery", "protection switched off", CODE + CONFIG,
     [r"csrf_exempt|csrf\s*[:=]\s*(false|False)|csrf\(\)\s*\.disable|WTF_CSRF_ENABLED\s*=\s*False"
      r"|skip_before_action\s+:verify_authenticity_token|IgnoreAntiforgeryToken"]),

    ("security misconfiguration", "risky setting", CODE + CONFIG,
     [r"\bdebug\s*[:=]\s*(True|true)\b|Access-Control-Allow-Origin[\"']?\s*[,:=]\s*[\"']\*"
      r"|origins?\s*[:=]\s*\[?\s*[\"']\*|allow_origins\s*=\s*\[\s*[\"']\*|ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*"
      r"|[\"']0\.0\.0\.0[\"']|privileged\s*:\s*true|--no-sandbox"]),

    ("mass assignment", "request copied into an object", CODE,
     [r"\*\*\s*request\.(json|form|data|args|POST|GET)|Object\.assign\s*\([^)]*\b(req|body)\b"
      r"|_\.(merge|defaultsDeep|set)\s*\(|\.update\s*\(\s*\*?\*?request\.|params\.permit!|__proto__"
      r"|\.update_attributes\s*\(\s*params|fields\s*=\s*[\"']__all__[\"']|BeanUtils\.copyProperties"]),

    ("race condition", "check before use", CODE,
     [r"(?<![\w.>])(mktemp|tempnam|tmpnam|access)\s*\(|os\.access\s*\(|tempfile\.mktemp\s*\("]),

    # PowerShell. Names are matched in any letter case, as the language does.
    ("command injection", "process start", PS,
     [PS_LINE, r"(?i)\bStart-Process\b|\bsaps\s|Process\]::Start\b|ProcessStartInfo"
      r"|(^|[;{=|])\s*(@\()?&\s*(\$[\w:.]+|\([^()]*\)|\"[^\"]*\$[^\"]*\")\s[^|;]*[$@]\w"
      r"|\bcmd(\.exe)?[\"']?\s+/[ck]\b|\b(powershell|pwsh)(\.exe)?\b.*\s-(c|command|e|ec|enc\w*)\b"
      r"|\bInvoke-Command\b|\bInvoke-(Wmi|Cim)Method\b|Wscript\.Shell|Shell\.Application"]),
    ("code injection", "evaluated input", PS,
     [PS_LINE, r"(?i)\bInvoke-Expression\b|\biex\b|ScriptBlock\]::Create|\.(InvokeScript|AddScript"
      r"|ExpandString|NewScriptBlock)\s*\(|Assembly\]::(Unsafe)?Load(From|File)?\s*\("
      r"|\bAdd-Type\b[^|;]*\$\w|\b(Import-Module|ipmo)\b[^|;]*\$(?!PSScriptRoot|true|false)\w"
      r"|(^|[;{(=])\s*\.\s+[\"(]?\$(?!PSScriptRoot)\w"]),
    ("unsafe deserialization", "object decoder", PS,
     [PS_LINE, r"(?i)\bImport-Clixml\b|PSSerializer\]::Deserialize|BinaryFormatter|LosFormatter"
      r"|NetDataContractSerializer|ObjectStateFormatter|SoapFormatter|SimpleTypeResolver"
      r"|TypeNameHandling"]),
    ("path traversal", "file access", PS,
     [PS_LINE, r"(?i)\b(Get|Set|Add|Clear)-Content\b|\bOut-File\b|\b(Remove|Copy|Move|Rename|New)-Item\b"
      r"|\bExpand-Archive\b|ExtractToDirectory|ExtractToFile|IO\.(File|Directory)\]::\w+\s*\("
      r"|IO\.Stream(Reader|Writer)\b", r"\$"]),
    ("server-side request forgery", "outbound request", PS,
     [PS_LINE, r"(?i)\bInvoke-(WebRequest|RestMethod)\b|\b(iwr|irm)\s|\b(curl|wget)(\.exe)?\s+[-$\"'h]"
      r"|Net\.WebClient|HttpClient\b|WebRequest\]::Create|\bStart-BitsTransfer\b"
      r"|\bNew-WebServiceProxy\b|Sockets\.TcpClient"]),
    ("SQL injection", "query built from text", PS,
     [PS_LINE, r"(?i)\bselect\s.+\sfrom\s|\binsert\s+into\s|\bupdate\s+\S+\s+set\s|\bdelete\s+from\s",
      r"(?i)\b(select|insert|update|delete)\s.*(\$[\w({]|\{\d\}|[\"']\s*\+)"]),
    ("SQL injection", "raw query call", PS,
     [PS_LINE, r"(?i)\bInvoke-Sqlcmd\b|\.CommandText\s*=|Sql(Command|DataAdapter)\b", r"\$[\w({].*\$[\w({]"
      r"|=.*\$|\(.*\$"]),
    ("SQL injection", "directory filter", PS,
     [PS_LINE, r"(?i)\.Filter\s*=.*\$|\s-LDAPFilter\b.*\$|\bGet-AD\w+\b.*-Filter\b.*[\"{].*\$"
      r"|\bDirectorySearcher\b.*\$|DirectoryServices\.Protocols\.SearchRequest"]),
    ("missing authentication", "entry point", PS,
     [PS_LINE, r"(?i)\bHttpListener\b|\.GetContext(Async)?\s*\(|\bTcpListener\b|\bUdpClient\b"
      r"|NamedPipeServerStream|\bAdd-PodeRoute\b|\bNew-PolarisRoute\b|\bNew-(UD|PSU)Endpoint\b"
      r"|\bRegister-PSSessionConfiguration\b"]),
    ("missing authorization", "permission or privilege set up", PS,
     [PS_LINE, r"(?i)\bSet-Acl\b|AccessRule\s*\(|\bicacls(\.exe)?\b.*/grant|\bNew-SmbShare\b"
      r"|\b(Register-ScheduledTask|New-ScheduledTaskPrincipal|New-Service)\b|\bschtasks(\.exe)?\b.*/create"
      r"|\bsc\.exe\b.*\b(create|config|sdset)\b"]),
    ("information exposure", "secret made readable", PS,
     [PS_LINE, r"(?i)SecureStringTo(BSTR|Global|CoTask)\w*|GetNetworkCredential\s*\("
      r"|\bConvertFrom-SecureString\b.*-AsPlainText|\bStart-Transcript\b"]),
    ("hardcoded credentials", "possible embedded secret", PS,
     [r"(?i)\bConvertTo-SecureString\s+(-String\s+)?[\"'][^\"'$]{6,}[\"']|\s-Password\s+[\"'][^\"'$]{6,}[\"']"
      r"|NetworkCredential\s*\(\s*[\"'][^\"']+[\"']\s*,\s*[\"'][^\"'$]{6,}[\"']"]),
    ("cryptographic failure", "weak or disabled protection", PS,
     [PS_LINE, r"(?i)-Skip(Certificate|CA|CN|Revocation)Check\b|ServerCertificate(Custom)?Validation"
      r"|\bVerifyServerCertificate\b|DangerousAcceptAny|TrustAllCert|CertificatePolicy"
      r"|-Algorithm\s+[\"']?(MD5|SHA1)\b|\b(MD5|SHA1)(CryptoServiceProvider|Managed|Cng)?\]::"
      r"|\b(MD5|SHA1)CryptoServiceProvider|CipherMode\]::ECB|SecurityProtocolType\]::(Ssl3|Tls(11)?\b)"
      r"|-AllowUnencryptedAuthentication"]),
    ("cryptographic failure", "predictable random value", PS,
     [PS_LINE, r"(?i)\bGet-Random\b|New-Object\s+(System\.)?Random\b|\[(System\.)?Random\]::new"]),
    ("XML external entity", "XML parser", PS,
     [PS_LINE, r"(?i)XmlTextReader|XmlReader\]::Create|\bXmlDocument\b|XmlUrlResolver|XPathDocument"
      r"|DtdProcessing\b(?!.*Prohibit)"]),
    ("security misconfiguration", "risky setting", PS,
     [PS_LINE, r"(?i)\bSet-ExecutionPolicy\b.*(Bypass|Unrestricted)|-MpPreference\b.*-(Exclusion|Disable)"
      r"|\bAllowUnencrypted\b|WSMan:.*TrustedHosts|\bEnable-WSManCredSSP\b|\bEnable-PSRemoting\b"
      r"|\bSet-NetFirewallProfile\b.*-Enabled\b.*False|https?://[+*]:"
      r"|(ItemProperty|reg(\.exe)?\s+add)\b.*(LocalAccountTokenFilterPolicy|EnableLUA)"]),
    ("race condition", "fixed name in a shared folder", PS,
     [PS_LINE, r"(?i)(\$env:(TEMP|TMP)\b|GetTempPath\s*\().*[\\/\"']|\$\w+\s*=\s*[\"'][^\"']*\\Windows\\Temp\\",
      r"(?i)^(?!.*(New-?Guid|GetRandomFileName))"]),
]


def is_test(path: str) -> bool:
    parts = PurePosixPath(path.lower()).parts
    name = parts[-1]
    return (bool(TEST_PARTS & set(parts[:-1])) or name.startswith("test_")
            or bool(re.search(r"([._-]test|_spec|\.spec|\.tests?)\.\w+$", name)) or name == "conftest.py")


def is_code(path: str) -> bool:
    return path.lower().endswith(CODE + PS) and not is_test(path)


def scan_lines(path: str, lines) -> list[list]:
    """[class, kind, path, line number, text] for each line of one file that matches."""
    low = path.lower()
    active = [(cls, kind, [re.compile(p) for p in patterns])
              for cls, kind, extensions, patterns in PATTERNS if low.endswith(extensions)]
    hits, kept = [], {}
    for number, line in enumerate(lines, 1):
        line = line[:WIDTH]
        for cls, kind, patterns in active:
            if kept.get(cls, 0) < PER_FILE and all(p.search(line) for p in patterns):
                kept[cls] = kept.get(cls, 0) + 1
                # Never copy what may be a secret into a prompt, transcript or report.
                text = "(text withheld)" if cls == "hardcoded credentials" else line.strip()
                hits.append([cls, kind, path, number, text])
    return hits


@dataclass(frozen=True)
class Hit:
    weakness: str
    kind: str
    file: str
    line: int
    text: str


class Inventory:
    def __init__(self, hits: list[Hit] = (), error: str = ""):
        self.hits = list(hits)
        self.error = error

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for hit in self.hits:
            out[hit.weakness] = out.get(hit.weakness, 0) + 1
        return out

    def by_file(self, weakness: str) -> dict[str, list[Hit]]:
        out: dict[str, list[Hit]] = {}
        for hit in self.hits:
            if hit.weakness == weakness:
                out.setdefault(hit.file, []).append(hit)
        return out

    def leads(self, weakness: str, scope: str, limit: int = 40) -> list[Hit]:
        """Hits of one class in the files a task's scope names."""
        named = [hits for file, hits in self.by_file(weakness).items() if names(file, scope.lower())]
        return [hit for hits in named for hit in hits][:limit]

    def summary(self, order: list[str], limit: int = 12) -> str:
        """For the reconnaissance agent: per class, which files have how many hits."""
        lines = []
        for weakness in order:
            files = self.by_file(weakness)
            if not files:
                continue
            ranked = sorted(files.items(), key=lambda item: -len(item[1]))
            shown = ", ".join(f"{file} ({len(hits)})" for file, hits in ranked[:limit])
            more = f", and {len(ranked) - limit} more files" if len(ranked) > limit else ""
            lines.append(f"- {weakness} [{ranked[0][1][0].kind}]: {shown}{more}")
        return "\n".join(lines)


def names(file: str, scope: str) -> bool:
    """Whether free text mentions a file: by its path, or by a name long enough to trust."""
    low, scope = file.lower(), scope.lower()
    name = low.rsplit("/", 1)[-1]
    if re.search(rf"(?<![\w./-]){re.escape(low)}(?![\w-])", scope):
        return True
    return len(name) > 4 and re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", scope) is not None


def build(root, files: list[str]) -> Inventory:
    job = {"root": str(root), "files": [f for f in files if f.lower().endswith(ANY) and not is_test(f)]}
    try:
        done = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", __file__], input=json.dumps(job),
            capture_output=True, text=True, encoding="utf-8", timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return Inventory(error=f"pattern scan: gave up after {TIMEOUT} seconds, so agents got no leads")
    if done.returncode != 0:
        return Inventory(error=f"pattern scan: failed, so agents got no leads: {done.stderr.strip()[-300:]}")
    return Inventory([Hit(*hit) for hit in json.loads(done.stdout)])


if __name__ == "__main__":
    import pathlib

    request = json.load(sys.stdin)
    found = []
    for rel in request["files"]:
        try:
            content = pathlib.Path(request["root"], rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found += scan_lines(rel, content.splitlines())
    json.dump(found, sys.stdout)
