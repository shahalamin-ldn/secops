import http.client
import json
import re
import sys
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import webui  # noqa: E402

CARD = json.loads((HERE / "tool.json").read_text(encoding="utf-8"))


class WebServer(unittest.TestCase):
    """The same hardening checks every tool in the toolbox gets."""

    @classmethod
    def setUpClass(cls):
        cls.server = webui.make_server(0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}", "Content-Type": "application/json"}
        h.update(headers or {})
        c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r.getheader("Content-Security-Policy"), data

    def test_pages(self):
        for path in ("/", "/app.js", "/kit.js", "/style.css", "/base.css", "/theme.js"):
            status, csp, _ = self.req("GET", path)
            self.assertEqual(status, 200, path)
            self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(self.req("GET", "/webui.py")[0], 404)

    def test_card_matches_actions(self):
        self.assertEqual({a["name"] for a in CARD["actions"]}, set(webui.ACTIONS))
        probe = next(a for a in CARD["actions"] if "probe" in a)
        self.assertEqual(self.req("POST", f"/api/{probe['name']}", probe["probe"])[0], 200)

    def test_refusals(self):
        probe = next(a["name"] for a in CARD["actions"] if "probe" in a)
        self.assertEqual(self.req("GET", "/", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.req("POST", f"/api/{probe}", {}, {"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.req("POST", f"/api/{probe}", {}, {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.req("POST", "/api/nope", {})[0], 404)
        # announce a body that's too big without sending it (sending it would just break the pipe)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.putrequest("POST", f"/api/{probe}", skip_host=True)
        for k, v in (("Host", f"127.0.0.1:{self.port}"), ("Content-Type", "application/json"), ("Content-Length", str(webui.MAX_BODY + 1))):
            c.putheader(k, v)
        c.endheaders()
        self.assertEqual(c.getresponse().status, 413)
        c.close()


class Hygiene(unittest.TestCase):
    def test_no_hidden_characters(self):
        for p in list(HERE.glob("*.py")) + list((HERE / "ui").glob("*")):
            self.assertIsNone(re.search("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", p.read_text(encoding="utf-8")), p.name)

    def test_text_only_rendering(self):
        for p in (HERE / "ui").glob("*.js"):
            js = p.read_text(encoding="utf-8")
            self.assertNotIn("innerHTML", js, p.name)
            self.assertNotIn("insertAdjacentHTML", js, p.name)


if __name__ == "__main__":
    unittest.main()
