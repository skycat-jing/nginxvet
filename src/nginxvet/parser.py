"""A small nginx configuration parser: directives, arguments and blocks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


class ParseError(ValueError):
    """The configuration could not be tokenised."""


@dataclass
class Directive:
    name: str
    args: List[str] = field(default_factory=list)
    block: Optional[List["Directive"]] = None
    line: int = 0

    def find(self, name: str) -> List["Directive"]:
        return [d for d in self.children if d.name == name]

    @property
    def children(self) -> List["Directive"]:
        return self.block if self.block is not None else []


def tokenize(text: str) -> List[Tuple[str, int]]:
    """Return (token, line) pairs. Braces and semicolons are single tokens."""
    tokens: List[Tuple[str, int]] = []
    line = 1
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\n":
            line += 1
            index += 1
            continue
        if char in " \t\r":
            index += 1
            continue
        if char == "#":
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char in "{};":
            tokens.append((char, line))
            index += 1
            continue
        if char in "'\"":
            quote = char
            start_line = line
            index += 1
            buffer: List[str] = []
            while index < length and text[index] != quote:
                if text[index] == "\\" and index + 1 < length:
                    buffer.append(text[index + 1])
                    index += 2
                    continue
                if text[index] == "\n":
                    line += 1
                buffer.append(text[index])
                index += 1
            if index >= length:
                raise ParseError(f"unterminated quote starting on line {start_line}")
            index += 1
            tokens.append(("".join(buffer), start_line))
            continue
        start = index
        while index < length and text[index] not in " \t\r\n{};#":
            index += 1
        tokens.append((text[start:index], line))
    return tokens


def _parse_block(tokens: List[Tuple[str, int]], index: int, depth: int) -> Tuple[List[Directive], int]:
    directives: List[Directive] = []
    while index < len(tokens):
        token, line = tokens[index]
        if token == "}":
            if depth == 0:
                raise ParseError(f"unexpected }} on line {line}")
            return directives, index + 1
        if token in (";", "{"):
            raise ParseError(f"unexpected {token} on line {line}")
        name = token
        index += 1
        args: List[str] = []
        while index < len(tokens):
            token, _ = tokens[index]
            if token == ";":
                index += 1
                directives.append(Directive(name=name, args=args, block=None, line=line))
                break
            if token == "{":
                index += 1
                block, index = _parse_block(tokens, index, depth + 1)
                directives.append(Directive(name=name, args=args, block=block, line=line))
                break
            if token == "}":
                raise ParseError(f"missing ; after {name} on line {line}")
            args.append(token)
            index += 1
        else:
            raise ParseError(f"missing ; after {name} on line {line}")
    if depth > 0:
        raise ParseError("unterminated block: missing }")
    return directives, index


def parse(text: str) -> List[Directive]:
    tokens = tokenize(text)
    directives, _ = _parse_block(tokens, 0, 0)
    return directives


def walk(directives: List[Directive], path: Tuple[str, ...] = ()):
    """Yield (directive, path) for every directive, descending into blocks."""
    for directive in directives:
        yield directive, path
        if directive.block is not None:
            label = directive.name
            if directive.args:
                label = f"{directive.name} {' '.join(directive.args)}"
            yield from walk(directive.block, path + (label,))
