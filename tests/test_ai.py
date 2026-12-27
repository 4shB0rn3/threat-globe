"""Checks the AI button against a pretend AI service."""
import json, sys, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from app import config, llm

NODE = {"kind": "attack", "ip": "203.0.113.5", "label": "test", "meta": {}}


class AiTests(unittest.TestCase):
    def ask(self, status, body):
        seen = {}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                seen.update(path=self.path, auth=self.headers["Authorization"],
                            body=json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(status); self.end_headers(); self.wfile.write(json.dumps(body).encode())
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        config.AI_API_KEY, config.AI_MODEL = "k", "m"
        config.AI_BASE_URL = f"http://127.0.0.1:{srv.server_port}/v1"
        try: return llm.explain_event(NODE), seen
        finally: srv.shutdown(); srv.server_close()

    def test_answer(self):
        r, seen = self.ask(200, {"choices": [{"message": {"content": " hello "}}]})
        self.assertEqual((r["summary"], r["source"]), ("hello", "ai"))
        self.assertEqual((seen["path"], seen["auth"], seen["body"]["model"]), ("/v1/chat/completions", "Bearer k", "m"))

    def test_problems_are_explained(self):
        for status, body, words in [(401, {}, "key was rejected"), (404, {}, "model name"),
                                    (200, {"choices": [{"message": {"content": None}}]}, "empty answer"),
                                    (200, {"x": 1}, "unexpected reply")]:
            r, _ = self.ask(status, body)
            self.assertEqual(r["source"], "template"); self.assertIn(words, r["summary"])

    def test_no_key(self):
        config.AI_API_KEY = ""
        self.assertEqual(llm.explain_event(NODE)["source"], "template")


if __name__ == "__main__":
    unittest.main()
