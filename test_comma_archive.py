import hashlib
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from comma_archive import Comma, CommaError

EMAIL = b"From: ada@example.com\r\nSubject: Hi\r\n\r\nHello\r\n"
SHA = hashlib.sha256(EMAIL).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append((self.path, self.headers["Authorization"]))
        status, headers, body = self.server.answers.pop(0)
        if status is None:
            return self.connection.close()
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for name, value in {"Content-Type": "application/json", "Content-Length": len(body), **headers}.items():
            self.send_header(name, str(value))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class CommaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.comma = Comma("tok_1", f"http://127.0.0.1:{cls.server.server_port}/api/v1")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.seen, self.server.answers = [], []
        patch = mock.patch("comma_archive.time.sleep")
        self.sleep = patch.start()
        self.addCleanup(patch.stop)

    def answer(self, *answers):
        self.server.answers += [(a + ({}, b""))[:3] if len(a) < 3 else a for a in answers]

    def sealed(self, kind, content_hash=SHA, algorithm="sha256"):
        self.answer((200, {}, {"record_type": kind, "integrity": {"content_hash": content_hash, "hash_algorithm": algorithm}}))

    def raw(self, body=EMAIL, content_type="message/rfc822", pinned=SHA):
        self.answer((200, {"Content-Type": content_type, "WORM-Content-Hash": f"sha-256={pinned}"}, body))

    def test_lists_follow_the_cursor(self):
        self.answer((200, {"Pagination-Next": 9}, [{"id": 8}, {"id": 9}]), (200, {}, [{"id": 10}]))
        rows = list(self.comma.records(42, record_type="message", source_id=None))
        self.assertEqual([r["id"] for r in rows], [8, 9, 10])
        self.assertEqual(self.server.seen[1], ("/api/v1/teams/42/worm_records?record_type=message&after=9", "Bearer tok_1"))

    def test_a_cursor_that_stands_still_ends_with_an_error(self):
        self.answer((200, {"Pagination-Next": 9}, [1]), (200, {"Pagination-Next": 9}, [1]))
        with self.assertRaisesRegex(CommaError, "same page"):
            list(self.comma.all("/teams"))

    def test_search_reads_all_pages(self):
        ok = {"search_available": True, "total": 3}
        self.answer((200, {}, {**ok, "records": [1, 2]}), (200, {}, {**ok, "records": [3]}))
        self.assertEqual(list(self.comma.search(42, "bonus")), [1, 2, 3])
        self.assertIn("page=2", self.server.seen[1][0])

    def test_a_search_that_did_not_work_is_not_an_empty_result(self):
        self.answer((200, {}, {"search_available": False, "total": 0, "records": []}), (200, {}, {"search_available": True, "degraded": True, "total": 0, "records": []}))
        for reason in ("not available", "failed"):
            with self.assertRaisesRegex(CommaError, reason):
                list(self.comma.search(42, "bonus"))
        self.answer((200, {}, {"search_available": True, "total": 0, "records": []}))
        self.assertEqual(list(self.comma.search(42, "bonus")), [])

    def test_an_email_is_checked_byte_for_byte(self):
        self.sealed("inbound_email")
        self.raw()
        self.assertEqual(self.comma.verify(5).result, "match")
        self.sealed("inbound_email")
        self.raw(EMAIL + b"!")
        self.assertEqual(self.comma.verify(5).result, "mismatch")
        self.sealed("inbound_email")
        self.raw(pinned="0" * 64)
        self.assertEqual(self.comma.verify(5).result, "cannot check")

    def test_an_email_without_its_original_is_not_called_tampered(self):
        self.sealed("inbound_email")
        self.raw(b"{}", "application/json")
        self.assertEqual(self.comma.verify(5).result, "cannot check")
        self.sealed("inbound_email")
        self.raw(b"?", "application/octet-stream")
        self.assertEqual(self.comma.verify(5).result, "cannot check")
        self.sealed("inbound_email")
        self.answer((410, {}, {"record_type": "inbound_email"}))
        self.assertEqual(self.comma.verify(5).result, "cannot check")

    def test_files(self):
        with tempfile.TemporaryDirectory() as folder:
            good, bad = Path(folder, "good"), Path(folder, "bad")
            good.write_bytes(EMAIL)
            bad.write_bytes(b"other")
            for kind, file, result in (("artifact_version", good, "match"), ("artifact_version", bad, "mismatch"), ("attachment", good, "match"), ("attachment", bad, "cannot check"), ("attachment", None, "cannot check")):
                self.sealed(kind)
                self.assertEqual(self.comma.verify(5, file).result, result, (kind, file))

    def test_other_records_and_other_hashes_cannot_be_checked(self):
        for kind, algorithm in (("message", "sha256"), ("call", "sha256"), ("a_new_type", "sha256"), ("inbound_email", "blake3")):
            self.sealed(kind, algorithm=algorithm)
            self.assertEqual(self.comma.verify(5).result, "cannot check")
        self.assertEqual(len(self.server.seen), 4)  # no download, so no audit line

    def test_a_lost_answer_and_a_5xx_are_asked_for_again(self):
        self.answer((None,), (502, {}, b"<html>"), (200, {}, {"id": 42}))
        self.assertEqual(self.comma.get("/teams/42"), {"id": 42})

    def test_a_download_is_asked_for_once(self):
        self.sealed("inbound_email")
        self.answer((500, {}, {"error": "x"}))
        with self.assertRaises(CommaError):
            self.comma.verify(5)
        self.assertEqual(len(self.server.seen), 2)

    def test_the_rate_limit(self):
        self.answer((429, {"X-RateLimit-Reset": int(time.time()) + 20}, {"error": {"code": "rate_limit_exceeded", "message": "Try again"}}), (200, {}, []))
        self.assertEqual(self.comma.get("/teams"), [])
        self.assertTrue(18 < self.sleep.call_args[0][0] < 22)
        self.answer((429, {"Retry-After": 3600}, {"error": {"code": "rate_limit_exceeded", "message": "Try again"}}))
        with self.assertRaises(CommaError) as caught:
            self.comma.get("/teams")
        self.assertEqual((caught.exception.status, caught.exception.code), (429, "rate_limit_exceeded"))

    def test_errors_and_the_token(self):
        self.answer((401, {}, {"error": "Invalid token or no user signed in"}), (302, {"Location": "https://example.com/"}, b""))
        with self.assertRaisesRegex(CommaError, "401: Invalid token") as caught:
            self.comma.get("/teams")
        self.assertNotIn("tok_1", str(caught.exception))
        with self.assertRaisesRegex(CommaError, "302"):
            self.comma.get("/teams")
        for bad in ("", "a\nb", None):
            with self.assertRaises(ValueError):
                Comma(bad)
        with self.assertRaises(ValueError):
            self.comma.record("../teams")


if __name__ == "__main__":
    unittest.main()
