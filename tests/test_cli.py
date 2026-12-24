import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from nginxvet.cli import main

EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "site.conf")
CLEAN = os.path.join(os.path.dirname(__file__), "..", "examples", "clean.conf")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="site.conf"):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_example_exits_one(self):
        code, out, _ = self.run_cli([EXAMPLE])
        self.assertEqual(code, 1)
        self.assertIn("ssl-protocols-weak", out)

    def test_clean_example_exits_zero(self):
        code, out, _ = self.run_cli([CLEAN])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([EXAMPLE, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_output(self):
        code, out, _ = self.run_cli([EXAMPLE, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "autoindex-on" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/nope.conf"])
        self.assertEqual(code, 2)

    def test_broken_config_exits_two(self):
        path = self.write("server { listen 80;")
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("unterminated block", err)

    def test_directory_scan(self):
        path = self.write("http { server_tokens on; server { listen 80; } }", "a.conf")
        code, out, _ = self.run_cli([os.path.dirname(path), "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("server-tokens-on", out)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("ssl-protocols-weak", out)

    def test_context_includes_path(self):
        _, out, _ = self.run_cli([EXAMPLE, "--fail-on", "never"])
        self.assertIn("site.conf:", out)


if __name__ == "__main__":
    unittest.main()
