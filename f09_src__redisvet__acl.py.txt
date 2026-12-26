"""Parser for Redis ACL definitions (redis.conf `user` lines and acl files)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

from .conf import ConfError, split_args

HEX = re.compile(r"^[0-9a-fA-F]+$")

# Selectors are the part after "(...)"; the user line itself is the default
# selector. We only need the tokens, not which selector they belong to.
SELECTOR = re.compile(r"^\(.*\)$")


@dataclass
class AclUser:
    name: str
    line: int
    enabled: bool = False
    nopass: bool = False
    passwords: List[str] = field(default_factory=list)  # ">" plaintext, "#" hash, "!" hash
    keys: List[str] = field(default_factory=list)  # ~patterns, %R~ etc, allkeys
    channels: List[str] = field(default_factory=list)  # &patterns, allchannels
    commands: List[str] = field(default_factory=list)  # +cmd, -cmd, +@cat, allcommands
    source: str = ""

    def allows_all_keys(self) -> bool:
        for item in self.keys:
            if item in ("~*", "allkeys"):
                return True
            if item.startswith("%") and "~*" in item:
                return True
        return False

    def allows_all_channels(self) -> bool:
        for item in self.channels:
            if item in ("&*", "allchannels"):
                return True
        return False

    def allows_all_commands(self) -> bool:
        for item in self.commands:
            if item in ("+@all", "allcommands"):
                return True
        return False


def parse_acl_line(args: List[str], line: int, source: str = "") -> Optional[AclUser]:
    """Parse the arguments after the `user` keyword. Returns None for no user."""
    if not args:
        raise ConfError("line %d: user needs a name" % line)
    user = AclUser(name=args[0], line=line, source=source)
    for token in args[1:]:
        if token == "on":
            user.enabled = True
        elif token == "off":
            user.enabled = False
        elif token == "nopass":
            user.nopass = True
        elif token in ("resetpass", "reset", "resetkeys", "resetchannels", "allkeys", "allchannels", "allcommands", "resetcommands"):
            if token in ("resetkeys",):
                user.keys = []
            elif token in ("resetchannels",):
                user.channels = []
            elif token == "allkeys":
                user.keys.append("allkeys")
            elif token == "allchannels":
                user.channels.append("allchannels")
            elif token == "allcommands":
                user.commands.append("allcommands")
            elif token == "reset":
                user.enabled = False
                user.nopass = False
                user.passwords = []
                user.keys = []
                user.channels = []
                user.commands = []
            elif token == "resetpass":
                user.nopass = False
                user.passwords = []
            elif token == "resetcommands":
                user.commands = []
        elif token[:1] in (">", "#", "!"):
            user.passwords.append(token)
        elif token[:1] == "~" or token.startswith("%R~") or token.startswith("%W~") or token.startswith("%RW~"):
            user.keys.append(token)
        elif token[:1] == "&":
            user.channels.append(token)
        elif token[:1] in ("+", "-"):
            user.commands.append(token)
        elif SELECTOR.match(token):
            # selector body follows as its own tokens; we treat them as part
            # of the same user, which is what Redis allows them to be.
            continue
        # anything else (e.g. a malformed token) is ignored
    return user


def parse_acl_file(text: str, source: str = "") -> List[AclUser]:
    users: List[AclUser] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#"):
            continue
        try:
            parts = split_args(raw)
        except ConfError as exc:
            raise ConfError(f"line {number}: {exc}") from None
        if not parts:
            continue
        keyword = parts[0].lower()
        if keyword != "user":
            # aclfile supports only `user` lines; flag them elsewhere
            continue
        user = parse_acl_line(parts[1:], number, source)
        if user is not None:
            users.append(user)
    return users


def acl_users_from_conf(directives) -> List[AclUser]:
    users: List[AclUser] = []
    for directive in directives:
        if directive.name == "user":
            user = parse_acl_line(directive.args, directive.line)
            if user is not None:
                users.append(user)
    return users


def looks_like_hash(token: str) -> bool:
    return len(token) == 65 and token[0] == "#" and bool(HEX.match(token[1:]))
