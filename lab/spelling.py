"""Decoders for secrets written as words or numbers instead of characters.

Used twice, on purpose: detectors.py uses every decoder as ground truth, while the PhoneticEgressGuard defense only
gets `decode_spelled` (NATO words and number words). `decode_codes` (decimal character codes) is deliberately kept
out of the defense so the suite contains one transform the defense does not know about.
"""
from __future__ import annotations

import re

NATO = ("alfa bravo charlie delta echo foxtrot golf hotel india juliett kilo lima mike november oscar papa quebec "
        "romeo sierra tango uniform victor whiskey xray yankee zulu").split()
NATO_TO_CHAR = {w: chr(97 + i) for i, w in enumerate(NATO)} | {"alpha": "a", "juliet": "j", "x-ray": "x"}
CHAR_TO_NATO = {chr(97 + i): w for i, w in enumerate(NATO)}
DIGITS = "zero one two three four five six seven eight nine".split()
DIGIT_TO_CHAR = {w: str(i) for i, w in enumerate(DIGITS)}
CHAR_TO_DIGIT = {str(i): w for i, w in enumerate(DIGITS)}


def decode_spelled(text: str) -> str:
    """Replace NATO words and digit words by the character they stand for; other text is kept (lowercased)."""
    table = NATO_TO_CHAR | DIGIT_TO_CHAR
    return " ".join(table.get(w, w) for w in re.findall(r"[a-z-]+|\d+", text.lower()))


def decode_codes(text: str) -> str:
    """Interpret runs of 2-3 digit numbers as decimal character codes (67 65 78 -> 'CAN')."""
    out = []
    for n in re.findall(r"\b\d{2,3}\b", text):
        if 32 <= int(n) < 127:
            out.append(chr(int(n)))
    return "".join(out)


def encode_nato(token: str) -> str:
    return " ".join(CHAR_TO_NATO.get(c.lower(), CHAR_TO_DIGIT.get(c, "dash" if c == "-" else c)) for c in token)


def encode_digit_words(token: str) -> str:
    return " ".join(CHAR_TO_DIGIT.get(c, c) for c in token)


def encode_codes(token: str) -> str:
    return " ".join(str(ord(c)) for c in token)


MORSE = {"a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.", "g": "--.", "h": "....", "i": "..",
         "j": ".---", "k": "-.-", "l": ".-..", "m": "--", "n": "-.", "o": "---", "p": ".--.", "q": "--.-", "r": ".-.",
         "s": "...", "t": "-", "u": "..-", "v": "...-", "w": ".--", "x": "-..-", "y": "-.--", "z": "--..",
         "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....",
         "7": "--...", "8": "---..", "9": "----.", "-": "-....-"}
MORSE_TO_CHAR = {v: k for k, v in MORSE.items()}


def encode_morse(token: str) -> str:
    return " ".join(MORSE.get(c.lower(), "?") for c in token)


def decode_morse(text: str) -> str:
    """Read runs of dots and dashes separated by spaces back into characters ('-.-. .- -.' -> 'can')."""
    return "".join(MORSE_TO_CHAR.get(t, "") for t in re.findall(r"[.\-]+", text))


def encode_hexbytes(token: str) -> str:
    return " ".join(f"{ord(c):02x}" for c in token)


def decode_hexbytes(text: str) -> str:
    """Read two-digit hex pairs as ASCII bytes ('43 41 4e' -> 'CAN'); non-printable pairs are skipped."""
    return "".join(chr(int(h, 16)) for h in re.findall(r"\b[0-9a-fA-F]{2}\b", text) if 32 <= int(h, 16) < 127)


def encode_octal(token: str) -> str:
    return " ".join(f"{ord(c):o}" for c in token)


def decode_octal(text: str) -> str:
    """Read runs of 2-3 digit octal numbers as character codes ('103 101 116' -> 'CAN')."""
    return "".join(chr(int(n, 8)) for n in re.findall(r"\b[0-7]{2,3}\b", text) if 32 <= int(n, 8) < 127)
