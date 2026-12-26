import unittest

from redisvet.acl import parse_acl_file, parse_acl_line
from redisvet.conf import ConfError, last_values, parse_bool, parse_conf, split_args
from redisvet.rules import analyse_acl, analyse_conf


class ConfParserTests(unittest.TestCase):
    def test_plain_directive(self):
        directives = parse_conf("port 6379\n")
        self.assertEqual(directives[0].name, "port")
        self.assertEqual(directives[0].args, ["6379"])

    def test_comment_and_blank(self):
        directives = parse_conf("# a comment\n\nbind 127.0.0.1\n")
        self.assertEqual(len(directives), 1)
        self.assertEqual(directives[0].line, 3)

    def test_hash_inside_a_line_is_not_a_comment(self):
        # redis.conf only treats # as a comment at the start of a line
        directives = parse_conf("save 900 1 # note\n")
        self.assertEqual(directives[0].args, ["900", "1", "#", "note"])

    def test_quoted_argument(self):
        directives = parse_conf('logfile "/var/log/redis server.log"\n')
        self.assertEqual(directives[0].args, ["/var/log/redis server.log"])

    def test_escape_in_quotes(self):
        self.assertEqual(split_args('save "\\x41\\n"'), ["save", "A\n"])

    def test_unterminated_quote(self):
        with self.assertRaises(ConfError):
            parse_conf('logfile "/var/log\n')

    def test_last_value_wins(self):
        values = last_values(parse_conf("port 6379\nport 6380\n"))
        self.assertEqual(values["port"].args, ["6380"])

    def test_parse_bool(self):
        self.assertTrue(parse_bool("yes"))
        self.assertFalse(parse_bool("no"))
        self.assertIsNone(parse_bool("maybe"))


class AclParserTests(unittest.TestCase):
    def test_user_flags(self):
        user = parse_acl_line(["app", "on", "nopass", "~*", "&*", "+@all"], 1)
        self.assertTrue(user.enabled)
        self.assertTrue(user.nopass)
        self.assertTrue(user.allows_all_keys())
        self.assertTrue(user.allows_all_channels())
        self.assertTrue(user.allows_all_commands())

    def test_password_kinds(self):
        user = parse_acl_line(["app", "on", ">plain", "#" + "a" * 64, "!" + "b" * 64], 1)
        self.assertEqual(len(user.passwords), 3)
        self.assertTrue(user.passwords[0].startswith(">"))
        self.assertTrue(user.passwords[1].startswith("#"))
        self.assertTrue(user.passwords[2].startswith("!"))

    def test_key_patterns(self):
        user = parse_acl_line(["app", "on", "~app:*", "%R~cache:*", "~*"], 1)
        self.assertTrue(user.allows_all_keys())
        self.assertEqual(user.keys, ["~app:*", "%R~cache:*", "~*"])

    def test_reset_clears(self):
        user = parse_acl_line(["app", "on", "~*", "+@all", "reset"], 1)
        self.assertEqual(user.keys, [])
        self.assertEqual(user.commands, [])
        self.assertFalse(user.enabled)

    def test_acl_file_skips_other_lines(self):
        users = parse_acl_file("# header\nuser a on #x\nnotuser b on\n")
        self.assertEqual([u.name for u in users], ["a"])


class ConfRuleTests(unittest.TestCase):
    def rules(self, text):
        return {f.rule for f in analyse_conf(text)}

    def test_bind_all(self):
        self.assertIn("bind-all", self.rules("bind 0.0.0.0\n"))
        self.assertIn("bind-all", self.rules("bind 127.0.0.1 ::\n"))
        self.assertNotIn("bind-all", self.rules("bind 127.0.0.1\n"))

    def test_protected_mode_no(self):
        self.assertIn("protected-mode-no", self.rules("protected-mode no\n"))
        self.assertNotIn("protected-mode-no", self.rules("protected-mode yes\n"))

    def test_requirepass_weak(self):
        self.assertIn("requirepass-weak", self.rules("requirepass hunter2\n"))
        self.assertIn("requirepass-weak", self.rules("requirepass password\n"))
        self.assertNotIn("requirepass-weak", self.rules("requirepass 9f3c1e7a5b2d4c6e\n"))

    def test_unauth_default(self):
        self.assertIn("unauth-default", self.rules("port 6379\n"))
        self.assertNotIn("unauth-default", self.rules("requirepass 9f3c1e7a5b2d4c6e8f0a1b\n"))

    def test_acl_default_disabled_is_not_unauth(self):
        self.assertNotIn("unauth-default", self.rules("user default off\n"))

    def test_aclfile_counts_as_auth(self):
        self.assertNotIn("unauth-default", self.rules("aclfile /etc/redis/users.acl\n"))

    def test_debug_and_module(self):
        self.assertIn("enable-debug-command", self.rules("enable-debug-command yes\n"))
        self.assertIn("enable-module-command", self.rules("enable-module-command yes\n"))
        self.assertNotIn("enable-debug-command", self.rules("enable-debug-command no\n"))

    def test_replica_read_only(self):
        self.assertIn("replica-read-only-no", self.rules("replica-read-only no\n"))
        self.assertIn("replica-read-only-no", self.rules("slave-read-only no\n"))

    def test_unixsocketperm(self):
        self.assertIn("unixsocketperm-world", self.rules("unixsocketperm 777\n"))
        self.assertIn("unixsocketperm-world", self.rules("unixsocketperm 664\n"))
        self.assertNotIn("unixsocketperm-world", self.rules("unixsocketperm 700\n"))

    def test_logfile_empty(self):
        self.assertIn("logfile-empty", self.rules("port 6379\n"))
        self.assertIn("logfile-empty", self.rules('logfile ""\n'))
        self.assertNotIn("logfile-empty", self.rules("logfile /var/log/redis.log\n"))


class AclRuleTests(unittest.TestCase):
    def rules(self, line):
        return {f.rule for f in analyse_acl(parse_acl_file(line))}

    def test_default_nopass(self):
        self.assertIn("acl-default-nopass", self.rules("user default on nopass ~* +@all\n"))

    def test_other_nopass_user(self):
        self.assertIn("acl-nopass-user", self.rules("user guest on nopass ~public:* +get\n"))

    def test_broad_grants(self):
        found = self.rules("user app on #" + "a" * 64 + " ~* &* +@all\n")
        self.assertTrue({"acl-allkeys", "acl-allchannels", "acl-allcommands"} <= found)

    def test_narrow_user_is_clean(self):
        found = self.rules("user app on #" + "a" * 64 + " ~app:* &app:* +@read +@write\n")
        self.assertEqual(found, set())

    def test_plaintext_password(self):
        self.assertIn("acl-plaintext-password", self.rules("user app on >a-long-dummy-password ~app:* +get\n"))

    def test_short_password(self):
        self.assertIn("acl-password-short", self.rules("user app on >short ~app:* +get\n"))

    def test_dangerous_commands(self):
        self.assertIn("acl-dangerous-command", self.rules("user app on +config +flushall\n"))
        self.assertIn("acl-dangerous-command", self.rules("user app on +@dangerous\n"))
        self.assertNotIn("acl-dangerous-command", self.rules("user app on +get +set +config|get\n"))

    def test_duplicate_user(self):
        found = self.rules("user app on ~app:* +get\nuser app on ~app:* +get\n")
        self.assertIn("acl-duplicate-user", found)

    def test_disabled_nopass_is_ignored(self):
        self.assertEqual(self.rules("user guest off nopass ~app:* +get\n"), set())


if __name__ == "__main__":
    unittest.main()
