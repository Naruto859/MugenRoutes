"""Credential redaction for request diagnostics and stored log text."""

import json
import re
from urllib.parse import quote


def mask_api_key_prefix(key: str | None) -> str:
    if not key:
        return ""
    if key[:3].lower() == "sk-":
        key = key[3:]
    return validate_api_key_preview(key[:6] + "...")


def validate_api_key_preview(value: str | None) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[\x20-\x7e]{6}\.\.\.", value) else ""


def sanitize_log_text(value, secrets=()):
    text = redact_known_secrets(str(value), secrets).replace("\\/", "/")
    text = re.sub(r"(?i)\\u00([0-7][0-9a-f])", lambda match: chr(int(match.group(1), 16)), text)
    text = redact_known_secrets(text, secrets)
    text = re.sub(r"[^\x00-\x7F]+", " ", text)
    text = re.sub(r"(?i)\b(?:set-cookie|cookie)\s*:\s*[^\r\n\"']+", "Cookie: [REDACTED]", text)
    text = re.sub(r"(?i)\bBearer\s+[^\s\"'<>;,\\]+", "Bearer [REDACTED]", text)
    text = re.sub(r"(?i)\bsk-[A-Za-z0-9._~-]+", "[REDACTED_KEY]", text)
    text = re.sub(r"(?i)\b(?:gh[pousr]_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+)", "[REDACTED_KEY]", text)
    text = re.sub(r"(?i)([?&](?:key|token|api_key|access_token|password)=)[^&\s\"']+", r"\1[REDACTED]", text)
    text = re.sub(
        r"(?i)((?:https?|socks[45]h?)://)[^\s/@\"'<>]+@",
        r"\1[REDACTED_CREDENTIALS]@", text,
    )
    text = re.sub(
        r"(?<![\w/])[^:\s/@\"'<>]+:[^\s/@\"'<>]+@",
        "[REDACTED_CREDENTIALS]@", text,
    )
    text = re.sub(
        r"(?i)([\"']?(?:api[_-]?key|x-api-key|authorization|cookie|set-cookie|"
        r"proxy[_-]?(?:username|password)|password|access[_-]?token|secret)"
        r"[\"']?\s*[:=]\s*)"
        r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;\r\n}]+)",
        r'\1"[REDACTED]"', text,
    )
    return text


def _secret_forms(secrets):
    for secret in secrets:
        if isinstance(secret, str) and len(secret) >= 4:
            yield secret
            yield json.dumps(secret, ensure_ascii=True)[1:-1]
            yield json.dumps(secret, ensure_ascii=False)[1:-1]
            yield quote(secret, safe="")


def redact_known_secrets(text, secrets):
    return _redact_text(text, set(_secret_forms(secrets)))


def _redact_text(text, forms):
    forms = sorted({form for form in forms if form in text}, key=len, reverse=True)
    if not forms:
        return text
    return re.sub("|".join(map(re.escape, forms)), "[REDACTED]", text)


def redact_response_bytes(data, secrets):
    text = data.decode("utf-8", "surrogateescape")
    try:
        payload = json.loads(text)
    except ValueError:
        return redact_known_secrets(text, secrets).encode("utf-8", "surrogateescape")
    clean = redact_json(payload, secrets)
    return data if clean == payload else json.dumps(clean, ensure_ascii=True).encode()


def redact_json(value, secrets):
    return _redact_json(value, set(_secret_forms(secrets)))


def _redact_json(value, forms):
    if isinstance(value, str):
        return _redact_text(value, forms)
    if isinstance(value, list):
        return [_redact_json(item, forms) for item in value]
    if isinstance(value, dict):
        return {_redact_text(key, forms): _redact_json(item, forms)
                for key, item in value.items()}
    return value


class StreamingSecretRedactor:
    """Buffer complete SSE frames before redacting their data payloads."""

    def __init__(self, secrets):
        self.secrets = secrets
        self.pending = b""

    def feed(self, chunk, *, final=False):
        data = self.pending + chunk
        cursor = 0
        output = []
        for match in re.finditer(rb"\r\n\r\n|\r\n\n|\n\r\n|\n\n|\r\r(?!\n)", data):
            output.extend((self._frame(data[cursor:match.start()]), match[0]))
            cursor = match.end()
        self.pending = data[cursor:]
        if final:
            output.append(self._frame(self.pending))
            self.pending = b""
        return b"".join(output)

    def _frame(self, frame):
        lines = frame.splitlines(keepends=True)
        data = [line for line in lines if line.startswith(b"data:")]
        if not data:
            return frame
        payload = b"\n".join(line[5:].removeprefix(b" ").rstrip(b"\r\n") for line in data)
        if payload == b"[DONE]":
            return frame
        clean = redact_response_bytes(payload, self.secrets)
        if clean == payload:
            return frame
        return (b"".join(line if line.endswith((b"\r", b"\n")) else line + b"\n"
                         for line in lines if not line.startswith(b"data:"))
                + b"\n".join(b"data: " + line for line in clean.split(b"\n")))


def sanitize_log_fields(fields, secrets=()):
    return {key: sanitize_log_text(value, secrets) if isinstance(value, str) else value
            for key, value in fields.items()}
