"""Strict JSON for AZN-SPINE-FRAME-1.0 number tokens.

A number token that contains '.', 'e', or 'E' is refused. An integer must
be in canonical form and inside the safe integer range. Duplicate keys are
refused. This is the Python side of ``parseStrictJson``.

Author: Aziel Eliab
License: Apache-2.0
"""

from __future__ import annotations

import unicodedata

SAFE_INT = 9007199254740991


class StrictJsonError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def parse_strict(text: str):
    source = str(text)
    index = 0

    def skip() -> None:
        nonlocal index
        while index < len(source) and source[index] in " \n\r\t":
            index += 1

    def parse_value(depth: int):
        nonlocal index
        if depth > 32:
            raise StrictJsonError("JSON_DEPTH", "json too deep")
        skip()
        if index >= len(source):
            raise StrictJsonError("MALFORMED_JSON", "truncated json")
        ch = source[index]
        if ch == "{":
            return parse_object(depth)
        if ch == "[":
            return parse_array(depth)
        if ch == '"':
            return parse_string()
        if ch == "t":
            return literal("true", True)
        if ch == "f":
            return literal("false", False)
        if ch == "n":
            return literal("null", None)
        if ch == "-" or "0" <= ch <= "9":
            return parse_number()
        raise StrictJsonError("MALFORMED_JSON", "malformed json")

    def literal(word: str, result):
        nonlocal index
        if source[index : index + len(word)] != word:
            raise StrictJsonError("MALFORMED_JSON", "malformed json")
        index += len(word)
        return result

    def parse_number():
        nonlocal index
        start = index
        if source[index] == "-":
            index += 1
        if index < len(source) and source[index] == "0":
            index += 1
        elif index < len(source) and "1" <= source[index] <= "9":
            while index < len(source) and "0" <= source[index] <= "9":
                index += 1
        else:
            raise StrictJsonError("MALFORMED_JSON", "malformed json")
        if index < len(source) and source[index] == ".":
            index += 1
            if index >= len(source) or not ("0" <= source[index] <= "9"):
                raise StrictJsonError("MALFORMED_JSON", "malformed json")
            while index < len(source) and "0" <= source[index] <= "9":
                index += 1
        if index < len(source) and source[index] in "eE":
            index += 1
            if index < len(source) and source[index] in "+-":
                index += 1
            if index >= len(source) or not ("0" <= source[index] <= "9"):
                raise StrictJsonError("MALFORMED_JSON", "malformed json")
            while index < len(source) and "0" <= source[index] <= "9":
                index += 1
        token = source[start:index]
        if any(ch in token for ch in ".eE"):
            raise StrictJsonError("NONCANONICAL_NUMBER", "non-canonical number")
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > 4300:
            raise StrictJsonError("UNSAFE_INTEGER", "unsafe integer")
        try:
            value = int(token, 10)
        except ValueError as err:
            raise StrictJsonError("MALFORMED_JSON", "malformed json") from err
        if abs(value) > SAFE_INT:
            raise StrictJsonError("UNSAFE_INTEGER", "unsafe integer")
        if str(value) != token:
            raise StrictJsonError("NONCANONICAL_NUMBER", "non-canonical number")
        return value

    def push_unit(out: list[str], code: int) -> None:
        if out and 0xD800 <= ord(out[-1]) <= 0xDBFF and 0xDC00 <= code <= 0xDFFF:
            high = ord(out.pop())
            point = 0x10000 + ((high - 0xD800) << 10) + (code - 0xDC00)
            out.append(chr(point))
            return
        out.append(chr(code))

    def parse_string() -> str:
        nonlocal index
        index += 1
        out: list[str] = []
        while index < len(source):
            ch = source[index]
            if ch == '"':
                index += 1
                return "".join(out)
            if ch == "\\":
                index += 1
                if index >= len(source):
                    raise StrictJsonError("MALFORMED_JSON", "truncated json")
                esc = source[index]
                simple = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
                if esc in simple:
                    push_unit(out, ord(simple[esc]))
                    index += 1
                    continue
                if esc == "u":
                    hex_text = source[index + 1 : index + 5]
                    if len(hex_text) != 4 or any(c not in "0123456789abcdefABCDEF" for c in hex_text):
                        raise StrictJsonError("MALFORMED_JSON", "malformed json")
                    push_unit(out, int(hex_text, 16))
                    index += 5
                    continue
                raise StrictJsonError("MALFORMED_JSON", "malformed json")
            if ord(ch) < 32:
                raise StrictJsonError("MALFORMED_JSON", "malformed json")
            push_unit(out, ord(ch))
            index += 1
        raise StrictJsonError("MALFORMED_JSON", "truncated json")

    def parse_array(depth: int):
        nonlocal index
        index += 1
        rows = []
        skip()
        if index < len(source) and source[index] == "]":
            index += 1
            return rows
        while True:
            rows.append(parse_value(depth + 1))
            skip()
            if index < len(source) and source[index] == "]":
                index += 1
                return rows
            if index >= len(source) or source[index] != ",":
                raise StrictJsonError("MALFORMED_JSON", "malformed json")
            index += 1

    def parse_object(depth: int):
        nonlocal index
        index += 1
        obj: dict = {}
        folded_keys: set[str] = set()
        skip()
        if index < len(source) and source[index] == "}":
            index += 1
            return obj
        while True:
            skip()
            if index >= len(source) or source[index] != '"':
                raise StrictJsonError("MALFORMED_JSON", "malformed json")
            key = parse_string()
            folded = unicodedata.normalize("NFKC", key)
            if key in obj or folded in folded_keys:
                raise StrictJsonError("DUPLICATE_JSON_KEY", "duplicate json key")
            folded_keys.add(folded)
            skip()
            if index >= len(source) or source[index] != ":":
                raise StrictJsonError("MALFORMED_JSON", "malformed json")
            index += 1
            obj[key] = parse_value(depth + 1)
            skip()
            if index < len(source) and source[index] == "}":
                index += 1
                return obj
            if index >= len(source) or source[index] != ",":
                raise StrictJsonError("MALFORMED_JSON", "malformed json")
            index += 1

    value = parse_value(0)
    skip()
    if index != len(source):
        raise StrictJsonError("MALFORMED_JSON", "trailing json")
    return value
