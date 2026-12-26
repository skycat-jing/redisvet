import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from redisvet.cli import main

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")
CONF = os.path.join(EXAMPLES, "redis.conf")
CLEAN = os.path.join(EXAMPLES, "clean_redis.conf")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="redis.conf"):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_examples_exit_one(self):
        code, out, _ = self.run_cli([CONF])
        self.assertEqual(code, 1)
        self.assertIn("bind-all", out)
        self.assertIn("acl-default-nopass", out)

    def test_clean_example_exit_zero(self):
        code, out, _ = self.run_cli([CLEAN])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([CONF, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_low(self):
        path = self.write('requirepass 9f3c1e7a5b2d4c6e8f0a1b3c\nlogfile ""\n')
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli([path, "--fail-on", "low"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        code, out, _ = self.run_cli([CONF, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "bind-all" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/redis.conf"])
        self.assertEqual(code, 2)

    def test_broken_conf_exits_two(self):
        path = self.write('logfile "/var/log/redis\n')
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("line 1", err)

    def test_acl_file_is_scanned(self):
        path = self.write("user app on nopass ~* +@all\n", "users.acl")
        code, out, _ = self.run_cli([path])
        self.assertEqual(code, 1)
        self.assertIn("acl-nopass-user", out)
        self.assertIn("acl-allkeys", out)

    def test_directory_scan(self):
        path = self.write("bind 0.0.0.0\n", "redis.conf")
        code, out, _ = self.run_cli([os.path.dirname(path)])
        self.assertEqual(code, 1)
        self.assertIn("bind-all", out)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("acl-allkeys", out)

    def test_source_is_in_output(self):
        _, out, _ = self.run_cli([CONF, "--fail-on", "never"])
        self.assertIn("redis.conf:", out)


if __name__ == "__main__":
    unittest.main()
