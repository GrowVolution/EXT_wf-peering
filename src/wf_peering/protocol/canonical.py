import hashlib, json

from wf_peering.exceptions import CanonicalError

MAX_INT = 2 ** 53 - 1
MAX_DEPTH = 32
MAX_DOCUMENT = 2 * 1024 * 1024

_SHORT = {
    "\"": "\\\"",
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t"
}


def _string(value: str) -> str:
    out = ['"']
    for char in value:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            raise CanonicalError("Lone surrogates cannot be canonicalized.")
        if char in _SHORT:
            out.append(_SHORT[char])
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _key(value) -> str:
    if not isinstance(value, str):
        raise CanonicalError("Object keys must be strings.")
    if not value or any(not 0x20 <= ord(char) <= 0x7E for char in value):
        raise CanonicalError(f"Object key {value!r} must be non-empty printable ASCII.")
    return value


def _encode(value, depth: int) -> str:
    if depth > MAX_DEPTH:
        raise CanonicalError("Value is nested too deeply.")
    if value is None: return "null"
    if value is True: return "true"
    if value is False: return "false"
    if isinstance(value, int):
        if not -MAX_INT <= value <= MAX_INT:
            raise CanonicalError("Integers must stay within +/- 2^53 - 1.")
        return str(value)
    if isinstance(value, float):
        raise CanonicalError("Floating point numbers are not canonical.")
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(_key(key) for key in value)
        return "{" + ",".join(
            f"{_string(key)}:{_encode(value[key], depth + 1)}" for key in keys
        ) + "}"
    raise CanonicalError(f"Type {type(value).__name__} cannot be canonicalized.")


def canonical(value) -> bytes:
    return _encode(value, 0).encode("utf-8")


def canonical_text(value) -> str:
    return _encode(value, 0)


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def text_commitment(value) -> str | None:
    if value is None: return None
    return "sha256:" + hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _pairs(pairs: list) -> dict:
    out = {}
    for key, value in pairs:
        if key in out: raise CanonicalError("DUPLICATE_KEY")
        out[key] = value
    return out


def _refuse(_value):
    raise CanonicalError("NOT_CANONICAL")


def strict_loads(data, max_bytes: int = MAX_DOCUMENT):
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if len(raw) > max_bytes: raise CanonicalError("TOO_LARGE")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_float=_refuse,
                           parse_constant=_refuse)
    except CanonicalError: raise
    except RecursionError as exc: raise CanonicalError("TOO_DEEP") from exc
    except (UnicodeDecodeError, ValueError) as exc: raise CanonicalError("NOT_JSON") from exc
    try: canonical(value)
    except CanonicalError as exc:
        raise CanonicalError("TOO_DEEP" if "deeply" in str(exc) else "NOT_CANONICAL") from exc
    return value
