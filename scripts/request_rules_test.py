"""Hold the rules of `kube-noob vuln act --request` to ModSecurity itself (G701).

Needs Apache with mod_security2 (apt-get install apache2 libapache2-mod-security2). It starts one on a local port with
its own folder, sends requests that a rule is to refuse and some that it is not, and stops it. Usage:
request_rules_test.py [PORT]
"""

from __future__ import annotations

import http.client
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from kube_noob.vuln.act import modsecurity, shape

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18098
MODULES = "/usr/lib/apache2/modules"
SHAPES = [
    "path=/actuator/*;method=POST",
    "header:X-Route=*exec(*",
    "query=*${jndi:*",
    'body=*"class.module"*',
    "body=*.jndi.*",
]
#: method, path, headers, body, whether it is to be refused
ASKED = [
    ("POST", "/actuator/env", {}, "a=1", True),
    ("POST", "/x/../actuator/env", {}, "a=1", True),
    ("POST", "/%61ctuator/env", {}, "a=1", True),
    ("POST", "//actuator//env", {}, "a=1", True),
    ("GET", "/actuator/env", {}, "", False),
    ("POST", "/actuator;x=1/env", {}, "a=1", True),
    ("POST", "/actuator/env;x=1", {}, "a=1", True),
    ("POST", "/ACTUATOR/env", {}, "a=1", True),
    ("GET", "/", {"X-Route": "T(java).EXEC('id')"}, "", True),
    ("POST", "/", {"Content-Type": "application/json"}, '{"class.modul\\u0065": 1}', True),
    ("POST", "/", {"Content-Type": "multipart/form-data; boundary=B"},
     '--B\r\nContent-Disposition: form-data; name="x.jndi.y"\r\n\r\n1\r\n--B--\r\n', True),
    ("POST", "/actuatorish", {}, "a=1", False),
    ("GET", "/", {"X-Route": "T(java).exec('id')"}, "", True),
    ("GET", "/", {"X-Route": "T(java).executor"}, "", False),
    ("GET", "/?q=${jndi:ldap://x}", {}, "", True),
    ("GET", "/?q=%24%7bjndi:ldap://x%7d", {}, "", True),
    ("GET", "/?q=jndi:", {}, "", False),
    ("POST", "/", {"Content-Type": "application/json"}, '{"a":\n"class.module"}', True),
    ("POST", "/", {"Content-Type": "application/json"}, '{"a": "class"}', False),
]  # fmt: skip


def main() -> int:
    wrong = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        (root / "www").mkdir()
        (root / "www" / "index.html").write_text("here\n")
        (root / "rules.conf").write_text(modsecurity("CVE-2026-1001", [shape(s) for s in SHAPES]))
        load = "\n".join(
            f"LoadModule {n}_module {MODULES}/mod_{f}.so"
            for n, f in (("mpm_event", "mpm_event"), ("authz_core", "authz_core"), ("unique_id", "unique_id"),
                         ("dir", "dir"), ("security2", "security2"))
        )  # fmt: skip
        (root / "httpd.conf").write_text(
            f"ServerRoot {root}\nServerName localhost\nListen 127.0.0.1:{PORT}\nPidFile {root}/pid\n"
            f"ErrorLog {root}/log\n"
            f"{load}\nUser www-data\nGroup www-data\nDocumentRoot {root}/www\nDirectoryIndex index.html\n"
            f"FallbackResource /index.html\nSecRuleEngine On\nSecDataDir {root}\nInclude {root}/rules.conf\n"
        )
        server = subprocess.Popen(["apache2", "-f", str(root / "httpd.conf"), "-DFOREGROUND"])  # noqa: S607
        try:
            for _ in range(50):
                time.sleep(0.1)
                if (root / "pid").exists():
                    break
            for method, path, headers, body, refused in ASKED:
                c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
                kind = {"Content-Type": "application/x-www-form-urlencoded"} if body else {}
                c.request(method, path, body=body or None, headers={**kind, **headers})
                got = c.getresponse().status
                right = (got == 403) is refused
                wrong += not right
                print("right" if right else "WRONG", got, method, path, headers, body)
        finally:
            server.terminate()
            server.wait(20)
        if wrong:
            print((root / "log").read_text()[-3000:])
    print(f"{wrong} wrong" if wrong else "all right")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
