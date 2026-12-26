"""Reader for redis.conf directives."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


class ConfError(ValueError):
    """A redis.conf line could not be parsed."""


@dataclass
class Directive:
    name: str
    args: List[str]
    line: int


def split_args(line: str) -> List[str]:
    """Split a redis.conf line the way Redis does (sdssplitargs)."""
    args: List[str] = []
    index = 0
    length = len(line)
    while index < length:
        while index < length and line[index] in " \t\r":
            index += 1
        if index >= length:
            break
        char = line[index]
        if char in "\"'":
            quote = char
            index += 1
            buffer: List[str] = []
            closed = False
            while index < length:
                char = line[index]
                if char == "\\" and quote == '"' and index + 1 < length:
                    nxt = line[index + 1]
                    if nxt == "n":
                        buffer.append("\n")
                    elif nxt == "r":
                        buffer.append("\r")
                    elif nxt == "t":
                        buffer.append("\t")
                    elif nxt == "b":
                        buffer.append("\b")
                    elif nxt == "a":
                        buffer.append("\a")
                    elif nxt == "x" and index + 3 < length:
                        try:
                            buffer.append(chr(int(line[index + 2 : index + 4], 16)))
                        except ValueError:
                            buffer.append(nxt)
                            index += 1
                        else:
                            index += 2
                    else:
                        buffer.append(nxt)
                    index += 2
                    continue
                if char == quote:
                    closed = True
                    index += 1
                    break
                buffer.append(char)
                index += 1
            if not closed:
                raise ConfError("unterminated quote")
            args.append("".join(buffer))
            continue
        start = index
        while index < length and line[index] not in " \t\r":
            index += 1
        args.append(line[start:index])
    return args


def parse_conf(text: str) -> List[Directive]:
    directives: List[Directive] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#"):
            continue
        try:
            parts = split_args(raw)
        except ConfError as exc:
            raise ConfError(f"line {number}: {exc}") from None
        if not parts:
            continue
        directives.append(Directive(name=parts[0].lower(), args=parts[1:], line=number))
    return directives


def last_values(directives: List[Directive]) -> Dict[str, Directive]:
    """Redis keeps the last value given for a setting in the file."""
    values: Dict[str, Directive] = {}
    for directive in directives:
        values[directive.name] = directive
    return values


def parse_bool(value: str) -> Optional[bool]:
    text = value.strip().lower()
    if text in ("yes", "true", "1", "on"):
        return True
    if text in ("no", "false", "0", "off"):
        return False
    return None


def parse_int(value: str) -> Optional[int]:
    try:
        return int(value.strip())
    except (ValueError, AttributeError):
        return None


def parse_list(args: List[str]) -> List[str]:
    return [arg for arg in args if arg != ""]
