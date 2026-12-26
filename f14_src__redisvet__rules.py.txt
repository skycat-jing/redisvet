"""Rules for redisvet: redis.conf settings and Redis ACL users."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .acl import AclUser, acl_users_from_conf
from .conf import Directive, last_values, parse_bool, parse_conf

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "bind-all": "high",
    "unauth-default": "high",
    "acl-default-nopass": "high",
    "acl-nopass-user": "high",
    "protected-mode-no": "medium",
    "requirepass-weak": "medium",
    "enable-debug-command": "medium",
    "enable-module-command": "medium",
    "replica-read-only-no": "medium",
    "unixsocketperm-world": "medium",
    "acl-allkeys": "medium",
    "acl-allchannels": "medium",
    "acl-allcommands": "medium",
    "acl-plaintext-password": "medium",
    "acl-dangerous-command": "medium",
    "logfile-empty": "low",
    "acl-password-short": "low",
    "acl-duplicate-user": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

CONF_RULES = {
    "bind-all",
    "unauth-default",
    "protected-mode-no",
    "requirepass-weak",
    "enable-debug-command",
    "enable-module-command",
    "replica-read-only-no",
    "unixsocketperm-world",
    "logfile-empty",
}

ACL_RULES = {
    "acl-default-nopass",
    "acl-nopass-user",
    "acl-allkeys",
    "acl-allchannels",
    "acl-allcommands",
    "acl-plaintext-password",
    "acl-dangerous-command",
    "acl-password-short",
    "acl-duplicate-user",
}

COMMON_PASSWORDS = {
    "password",
    "redis",
    "changeme",
    "admin",
    "123456",
    "12345678",
    "qwerty",
    "letmein",
    "redispass",
    "secret",
}

DANGEROUS_COMMANDS = {
    "flushall",
    "flushdb",
    "debug",
    "config",
    "shutdown",
    "module",
    "keys",
    "eval",
    "evalsha",
    "function",
    "migrate",
    "replicaof",
    "slaveof",
    "save",
    "bgsave",
    "acl",
    "client",
    "monitor",
    "swapdb",
    "restore",
    "sort",
}

DANGEROUS_CATEGORIES = {"@dangerous"}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, line: int, message: str, subject: str = "", source: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=line,
        subject=subject,
        source=source,
    )


def _is_wide_bind(value: str) -> bool:
    text = value.strip().strip("\"'")
    return text in ("0.0.0.0", "::", "*", "0.0.0.0/0", "::/0")


def analyse_conf(text: str) -> List[Finding]:
    directives = parse_conf(text)
    values = last_values(directives)
    findings: List[Finding] = []

    bind = values.get("bind")
    if bind and any(_is_wide_bind(arg) for arg in bind.args):
        findings.append(
            _finding(
                "bind-all",
                bind.line,
                "bind includes an all-address value, so Redis listens on every interface",
                " ".join(bind.args),
            )
        )

    protected = values.get("protected-mode")
    if protected and parse_bool(protected.args[0] if protected.args else "") is False:
        findings.append(
            _finding(
                "protected-mode-no",
                protected.line,
                "protected-mode no removes the safety net that refuses remote connections when no password is set",
            )
        )

    requirepass = values.get("requirepass")
    if requirepass:
        password = requirepass.args[0] if requirepass.args else ""
        if len(password) < 16 or password.lower() in COMMON_PASSWORDS:
            findings.append(
                _finding(
                    "requirepass-weak",
                    requirepass.line,
                    "requirepass is short or a common word; use at least 16 random characters",
                )
            )

    default_user = _default_user(directives)
    has_aclfile = "aclfile" in values
    has_password = bool(requirepass and requirepass.args and requirepass.args[0])
    if not has_password and not has_aclfile and default_user is None:
        findings.append(
            _finding(
                "unauth-default",
                requirepass.line if requirepass else 0,
                "no password is set for the default user; any client that can reach the port can run commands",
                "default",
            )
        )

    debug_cmd = values.get("enable-debug-command")
    if debug_cmd and debug_cmd.args and debug_cmd.args[0].lower() == "yes":
        findings.append(
            _finding(
                "enable-debug-command",
                debug_cmd.line,
                "enable-debug-command yes lets remote clients use DEBUG, which can crash the server",
            )
        )

    module_cmd = values.get("enable-module-command")
    if module_cmd and module_cmd.args and module_cmd.args[0].lower() == "yes":
        findings.append(
            _finding(
                "enable-module-command",
                module_cmd.line,
                "enable-module-command yes lets remote clients load native code with MODULE LOAD",
            )
        )

    replica = values.get("replica-read-only")
    if replica is None:
        replica = values.get("slave-read-only")
    if replica and replica.args and parse_bool(replica.args[0]) is False:
        findings.append(
            _finding(
                "replica-read-only-no",
                replica.line,
                "replica-read-only no lets clients write to the replica directly",
            )
        )

    sockperm = values.get("unixsocketperm")
    if sockperm and sockperm.args:
        try:
            mode = int(sockperm.args[0], 8)
        except ValueError:
            mode = 0
        if mode & 0o007:
            findings.append(
                _finding(
                    "unixsocketperm-world",
                    sockperm.line,
                    f"unixsocketperm {sockperm.args[0]} lets any local user connect to the socket",
                )
            )

    logfile = values.get("logfile")
    if logfile is None or not logfile.args or logfile.args[0] == "":
        findings.append(
            _finding(
                "logfile-empty",
                logfile.line if logfile else 0,
                "logfile is empty, so Redis logs go to stdout and are lost when started as a daemon",
            )
        )

    return findings


def _default_user(directives: List[Directive]) -> Optional[AclUser]:
    result: Optional[AclUser] = None
    for user in acl_users_from_conf(directives):
        if user.name == "default":
            result = user
    return result


def _allows_dangerous(user: AclUser) -> List[str]:
    hits: List[str] = []
    for token in user.commands:
        if not token.startswith("+"):
            continue
        body = token[1:].lower()
        if body in DANGEROUS_CATEGORIES:
            hits.append(token)
            continue
        if "|" in body:
            # an explicit subcommand such as +config|get is narrow enough
            continue
        if body in DANGEROUS_COMMANDS:
            hits.append(token)
    return hits


def analyse_acl(users: List[AclUser], source: str = "") -> List[Finding]:
    findings: List[Finding] = []
    seen: Dict[str, int] = {}

    for user in users:
        subject = f"user {user.name}"
        line = user.line

        if user.name in seen:
            findings.append(
                _finding(
                    "acl-duplicate-user",
                    line,
                    f"user {user.name} is defined again on line {seen[user.name]}; the later definition replaces the earlier one",
                    subject,
                )
            )
        else:
            seen[user.name] = line

        if user.enabled and user.nopass:
            if user.name == "default":
                findings.append(
                    _finding(
                        "acl-default-nopass",
                        line,
                        "the default user is on and accepts any password (nopass)",
                        subject,
                    )
                )
            else:
                findings.append(
                    _finding(
                        "acl-nopass-user",
                        line,
                        "this user is enabled with nopass, so anyone who knows the name can log in",
                        subject,
                    )
                )

        if user.allows_all_keys():
            findings.append(
                _finding(
                    "acl-allkeys",
                    line,
                    "the user can read and write every key (~*); limit keys to the prefixes the app uses",
                    subject,
                )
            )
        if user.allows_all_channels():
            findings.append(
                _finding(
                    "acl-allchannels",
                    line,
                    "the user can use every pub/sub channel (&*); limit channels to what the app needs",
                    subject,
                )
            )
        if user.allows_all_commands():
            findings.append(
                _finding(
                    "acl-allcommands",
                    line,
                    "the user has every command (+@all); grant only the command categories it needs",
                    subject,
                )
            )

        for password in user.passwords:
            if password.startswith(">"):
                findings.append(
                    _finding(
                        "acl-plaintext-password",
                        line,
                        "the password is stored in clear text in the file; use a SHA-256 hash (#...) instead",
                        subject,
                    )
                )
                if len(password) - 1 < 16:
                    findings.append(
                        _finding(
                            "acl-password-short",
                            line,
                            "the password is shorter than 16 characters",
                            subject,
                        )
                    )
            elif password.startswith("!"):
                pass

        dangerous = _allows_dangerous(user)
        if dangerous:
            findings.append(
                _finding(
                    "acl-dangerous-command",
                    line,
                    "the user is allowed dangerous commands: " + ", ".join(sorted(set(dangerous))),
                    subject,
                )
            )

    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.line, f.rule),
    )
