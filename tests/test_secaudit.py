# secaudit: ignore-file
"""Pruebas de SecAudit: python -m unittest discover -s tests -v"""
from __future__ import annotations

import http.client
import json
import os
import re
import tempfile
import threading
import unittest
from datetime import date, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

TMP = tempfile.mkdtemp()
os.environ["SECAUDIT_HOME"] = TMP   # nunca tocar el historial real del usuario

from secaudit import engine, intel, report, server, store  # noqa: E402
from secaudit.core import Finding, Report, mask  # noqa: E402
from secaudit.modules import code, network, web  # noqa: E402


def F(sev="HIGH", check="X", module="system", detail="d", **kw):
    return Finding(module, check, sev, detail, **kw)


class Core(unittest.TestCase):
    def test_score_and_grade(self):
        r = Report("t")
        self.assertEqual(r.score(), 100)
        r.add(F("CRITICAL"), F("HIGH"))
        self.assertTrue(0 < r.score() < 100)
        self.assertIn(r.to_dict()["grade"], "ABCDF")

    def test_invalid_severity(self):
        with self.assertRaises(ValueError):
            F("BOGUS")

    def test_id_stable_across_line_moves(self):
        a = F(module="code", check="SQL", detail="app.py:10")
        b = F(module="code", check="SQL", detail="app.py:99")
        c = F(module="code", check="SQL", detail="otro.py:10")
        self.assertEqual(a.id, b.id)
        self.assertNotEqual(a.id, c.id)

    def test_mask_hides_secret(self):
        m = mask("AKIAABCDEFGHIJKLMNOP")
        self.assertNotIn("EFGHIJKLMNOP", m)
        self.assertTrue(m.startswith("AKIA"))


class Network(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(network.parse_ports("22, 80,79-81"), [22, 79, 80, 81])
        self.assertEqual(network.parse_ports("10-8"), [8, 9, 10])
        with self.assertRaises(ValueError):
            network.parse_ports("0,70000")

    def test_validate_host_rejects_ranges(self):
        for bad in ("10.0.0.0/8", "a b", "x;rm -rf /", "0.0.0.0", "224.0.0.1"):
            with self.assertRaises(ValueError, msg=bad):
                network.validate_host(bad)
        self.assertEqual(network.validate_host(" 192.168.1.5 "), "192.168.1.5")

    def test_scan_localhost_open_port(self):
        import socket
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        try:
            res = network.scan("127.0.0.1", [port])
            self.assertTrue(any(str(port) in f.check for f in res))
        finally:
            srv.close()


class Web(unittest.TestCase):
    def test_registrable_domain(self):
        self.assertEqual(web.registrable("www.banco.com.ar"), "banco.com.ar")
        self.assertEqual(web.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(web.registrable("api.example.com"), "example.com")

    def test_normalize(self):
        self.assertEqual(web.normalize("ejemplo.com"), "https://ejemplo.com")
        for bad in ("javascript:alert(1)", "file:///etc/passwd", "ftp://x"):
            with self.assertRaises(ValueError):
                web.normalize(bad)

    def test_content_analysis(self):
        html = ('<script src="https://cdn.otro.com/a.js"></script><img src="http://x.com/i.png">'
                '<form action="http://ejemplo.com/login"><input type="password"></form>'
                '<meta name="generator" content="WordPress 5.1">')
        res = {f.check for f in web._content(html, "https://ejemplo.com/")}
        self.assertIn("Integridad de recursos externos (SRI)", res)
        self.assertIn("Contenido mixto", res)
        self.assertIn("Formulario envía datos sin cifrar", res)
        self.assertIn("Divulgación de tecnología (generator)", res)

    def test_ctx_is_per_audit(self):
        a, b = web.Ctx(), web.Ctx()
        a.relax()
        self.assertFalse(b.unverified, "relajar TLS en un escaneo no debe afectar a otro")


class Code(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        (self.d / "app.py").write_text(
            'KEY = "AKIAQWERTYUIOPASDFGH"\n'
            'password = "superSecreto123"\n'
            'example = "AKIAXXXXXXXXXXXXXXXX"\n'
            'cur.execute(f"SELECT * FROM u WHERE n={x}")\n'
            'subprocess.run(c, shell=True)  # nosec\n', encoding="utf-8")
        (self.d / ".github").mkdir()
        (self.d / ".github" / "ci.yml").write_text("on:\n  pull_request_target:\n", encoding="utf-8")

    def test_sast(self):
        res = code.sast(str(self.d))
        checks = [f.check for f in res]
        self.assertIn("Secreto: Clave AWS", checks)
        self.assertIn("SQL con f-string", checks)
        self.assertIn("CI: pull_request_target", checks)
        self.assertNotIn("Comando con shell=True", checks, "nosec debe silenciar patrones")
        self.assertEqual(checks.count("Secreto: Clave AWS"), 1, "los marcadores de ejemplo no son secretos")
        for f in res:
            self.assertNotIn("QWERTYUIOPASDFGH", f.evidence + f.detail, "el secreto no debe aparecer en el informe")
            self.assertNotIn("superSecreto123", f.evidence)

    def test_missing_dir(self):
        with self.assertRaises(ValueError):
            code.sast(str(self.d / "no-existe"))

    def test_dep_parsers(self):
        (self.d / "requirements.txt").write_text("django==2.0.1\nrequests>=2\n", encoding="utf-8")
        (self.d / "Cargo.lock").write_text('[[package]]\nname = "serde"\nversion = "1.0.0"\n', encoding="utf-8")
        deps = code._deps(self.d)
        self.assertIn(("PyPI", "django", "2.0.1", "requirements.txt"), deps)
        self.assertIn(("crates.io", "serde", "1.0.0", "Cargo.lock"), deps)
        self.assertEqual(len([d for d in deps if d[1] == "requests"]), 0, "sin versión fija no se consulta")


class Intel(unittest.TestCase):
    def test_attack_path_ransomware(self):
        fs = [F("HIGH", "Escucha 445 (SMB)", "network"), F("HIGH", "Último parche"), F("HIGH", "Firewall perfil Public")]
        paths = intel.attack_paths(fs)
        self.assertTrue(any(p["id"] == "ransomware" for p in paths))

    def test_no_path_when_passing(self):
        fs = [F("PASS", "Escucha 445 (SMB)", "network"), F("PASS", "Último parche")]
        self.assertEqual(intel.attack_paths(fs), [])

    def test_compliance_tags(self):
        f = F("HIGH", "Firewall perfil Public")
        intel.tag(f)
        self.assertTrue(any(t.startswith("CIS v8") for t in f.tags))

    def test_fix_script_quoting(self):
        f = F("HIGH", "Bad'Name\"; rm -rf /", fix="Set-NetFirewallProfile -Profile Public -Enabled True")
        out = intel.fix_scripts([f], "windows")["windows"]
        self.assertIn("Bad''Name", out, "las comillas simples se escapan en PowerShell")
        self.assertIn("Read-Host", out)
        sh = intel.fix_scripts([F("HIGH", "it's", fix="ufw --force enable")], "linux")["linux"]
        self.assertIn("'it'\\''s'", sh)

    def test_fix_commands_quote_untrusted_paths(self):
        from secaudit.core import ps_quote, sh_quote
        import shlex
        evil = "x'; rm -rf ~; echo '"
        self.assertEqual(shlex.split("chmod o-w " + sh_quote(evil)), ["chmod", "o-w", evil])
        self.assertEqual(ps_quote("$(calc)'.env"), "'$(calc)''.env'", "comillas simples: PowerShell no expande $()")

    @unittest.skipIf(os.name == "nt", "permisos POSIX")
    def test_permissions_fix_is_quoted(self):
        d = Path(tempfile.mkdtemp())
        p = d / "a'; touch PWNED; '"
        p.write_text("x")
        p.chmod(0o666)
        fx = [f.remediation for f in code.permissions(str(d)) if f.check == "Escribible por todos"][0]
        self.assertIn("'\\''", fx)

    def test_derive_fix_skips_placeholders(self):
        f = F("HIGH", "x", remediation="passwd -l <usuario>")
        intel.derive_fix(f)
        self.assertEqual(f.fix, "")


class Store(unittest.TestCase):
    def test_diff_and_ignore(self):
        r1 = Report("obj")
        r1.add(F("HIGH", "A"), F("HIGH", "B"))
        prev = r1.to_dict()
        r2 = Report("obj")
        r2.add(F("HIGH", "B"), F("HIGH", "C"))
        d = store.diff(prev, r2)
        self.assertEqual([x["check"] for x in d["resolved"]], ["A"])
        self.assertEqual(len(d["new"]), 1)

        past = (date.today() - timedelta(days=1)).isoformat()
        store.apply_ignore(r2, [{"check": "B", "reason": "ok"}, {"check": "C", "expires": past}])
        self.assertEqual([f.check for f in r2.findings], ["C"], "excepción vencida no oculta")
        self.assertEqual(len(r2.suppressed), 1)

    def test_bad_ignore_rules_do_not_crash(self):
        r = Report("obj")
        r.add(F("HIGH", "A"))
        store.apply_ignore(r, [{"check": "(["}, {"id": "x", "expires": "no-es-fecha"}, "basura", {"reason": "sin id"}])
        self.assertEqual(len(r.findings), 1)
        self.assertEqual(len(r.errors), 4)

    def test_engine_end_to_end_offline(self):
        d = tempfile.mkdtemp()
        Path(d, "a.py").write_text("eval(x)\n", encoding="utf-8")
        r = engine.scan(engine.Options(code=d, offline=True))
        self.assertIn("attack_paths", r.extra)
        self.assertIn("history", r.extra)
        self.assertTrue(any(f.check.startswith("eval") for f in r.findings))


class Html(unittest.TestCase):
    def test_no_script_breakout(self):
        r = Report("t")
        r.add(F("HIGH", "</script><script>alert(1)</script>", detail="<img src=x onerror=alert(1)>"))
        page = report.render(r.to_dict())
        self.assertEqual(page.count("</script>"), 2, "los datos no deben cerrar el bloque <script>")
        self.assertNotIn("<img src=x", page)
        self.assertIn("script-src 'sha256-", page)
        self.assertNotIn("'unsafe-inline'; img", page.split("script-src")[1][:60])

    def test_sarif(self):
        r = Report("t")
        r.add(F("HIGH", "SQL", module="code", detail="src/app.py:12"), F("PASS", "ok"))
        p = Path(tempfile.mkdtemp(), "r.sarif")
        report.to_sarif(r, str(p))
        s = json.loads(p.read_text(encoding="utf-8"))
        res = s["runs"][0]["results"]
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 12)


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.token = "T" * 43
        cls.state = server.State()
        cls.port = [0]
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(cls.token, cls.port, cls.state))
        cls.port[0] = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def req(self, method, path, headers=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port[0], timeout=5)
        h = {"Host": f"127.0.0.1:{self.port[0]}", **(headers or {})}
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read()

    def test_binds_loopback_only(self):
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")

    def test_requires_token(self):
        self.assertEqual(self.req("GET", "/api/status")[0], 403)
        self.assertEqual(self.req("GET", "/api/status", {"X-SA-Token": "x"})[0], 403)
        self.assertEqual(self.req("GET", "/api/status", {"X-SA-Token": self.token})[0], 200)
        self.assertEqual(self.req("GET", "/app")[0], 403)
        self.assertEqual(self.req("GET", "/?t=malo")[0], 403)

    def test_token_exchanged_for_cookie(self):
        st, hd, _ = self.req("GET", f"/?t={self.token}")
        self.assertEqual(st, 303)
        self.assertIn("HttpOnly", hd["Set-Cookie"])
        self.assertIn("SameSite=Strict", hd["Set-Cookie"])
        st, hd, body = self.req("GET", "/app", {"Cookie": f"sa={self.token}"})
        self.assertEqual(st, 200)
        self.assertIn("frame-ancestors 'none'", hd["Content-Security-Policy"])
        self.assertIn(self.token.encode(), body)

    def test_dns_rebinding_blocked(self):
        st, _, _ = self.req("GET", "/api/status", {"Host": "evil.com", "X-SA-Token": self.token})
        self.assertEqual(st, 421)

    def test_csrf_origin_blocked(self):
        st, _, _ = self.req("POST", "/api/scan", {"X-SA-Token": self.token, "Origin": "https://evil.com",
                                                  "Content-Type": "application/json"}, b"{}")
        self.assertEqual(st, 403)

    def test_input_validation(self):
        hdr = {"X-SA-Token": self.token, "Content-Type": "application/json"}
        for body in ({"scan": "10.0.0.0/8"}, {"web": "javascript:alert(1)"}, {"code": "Z:/no/existe/xyz"}, {"web": 5}):
            st, _, b = self.req("POST", "/api/scan", hdr, json.dumps(body).encode())
            self.assertEqual(st, 400, body)
        st, _, _ = self.req("POST", "/api/scan", hdr, b"x" * 20000)
        self.assertEqual(st, 400)
        st, _, _ = self.req("POST", "/api/scan", {"X-SA-Token": self.token, "Content-Type": "text/plain"}, b"{}")
        self.assertEqual(st, 415)

    def test_options_whitelist(self):
        o = server.options_from({"system": "yes", "network": True, "evil": "rm -rf"})
        self.assertFalse(o.system, "sólo True booleano activa un módulo")
        self.assertTrue(o.network)


if __name__ == "__main__":
    unittest.main()
