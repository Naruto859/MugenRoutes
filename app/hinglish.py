"""Local Hindi romanization for upstream JSON and downstream display text."""

import json
import re
from collections import defaultdict
from functools import lru_cache
from itertools import chain

from . import translate
from .language_translate import _json_ranges, _protected_ranges


_RUN = re.compile(r"[\u0900-\u097f]+")
_WIRE_RUN = re.compile(rb"(?:\xe0[\xa4\xa5][\x80-\xbf]|\\u09[0-7][a-f0-9])", re.I)
_REQUEST_HINT = re.compile(_WIRE_RUN.pattern + rb"|\\u005c|\x00", re.I)
_STRING_HINT = re.compile(r"[\u0900-\u097f]|\\u(?:09[0-7][a-f0-9]|005c)", re.I)
_JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"')
_JSON_ESCAPE = re.compile(r"\\(?:u[dD][89a-bA-B][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)")
_JSON_MEMBER = re.compile(r"[ \r\n\t]*:")
_MARKDOWN = re.compile(r"!?\[[^\]\n]*\]\([^\n)]*\)|\*{1,2}[^*\n]+\*{1,2}|(?<!\w)_{1,2}[^_\n]+_{1,2}(?!\w)|(?m:^[ \t]*(?:#{1,6} |>|[-*+] )[^\n]*$)")
_PROTECTION_MARKER = re.compile(r"[`~\[{:/_*#>]")
_CONSONANTS = dict(zip(
    "\u0915\u0916\u0917\u0918\u0919\u091a\u091b\u091c\u091d\u091e\u091f\u0920\u0921\u0922\u0923\u0924\u0925\u0926\u0927\u0928\u092a\u092b\u092c\u092d\u092e\u092f\u0930\u0932\u0935\u0936\u0937\u0938\u0939\u0958\u0959\u095a\u095b\u095c\u095d\u095e\u095f",
    "k kh g gh ng ch chh j jh ny t th d dh n t th d dh n p ph b bh m y r l v sh sh s h q kh g z r rh f y".split(),
))
_VOWELS = dict(zip("\u0905\u0906\u0907\u0908\u0909\u090a\u090b\u090f\u0910\u0913\u0914", "a aa i ee u oo ri e ai o au".split()))
_MARKS = dict(zip("\u093e\u093f\u0940\u0941\u0942\u0943\u0947\u0948\u094b\u094c", "a i i u oo ri e ai o au".split()))
_NUKTA = dict(zip("\u0915\u0916\u0917\u091c\u0921\u0922\u092b", "q kh g z r rh f".split()))
_COMMON = {
    "\u092e\u0948\u0902\u0928\u0947": "maine", "\u092e\u0948\u0902": "main",
    "\u0915\u094d\u092f\u093e": "kya", "\u0915\u093f\u092f\u093e": "kiya",
    "\u0939\u0948\u0902": "hain", "\u0939\u0942\u0901": "hoon",
    "\u0928\u0939\u0940\u0902": "nahi", "\u0914\u0930": "aur",
    "\u0906\u092a": "aap", "\u092c\u0939\u0941\u0924": "bahut",
    "\u0927\u0928\u094d\u092f\u0935\u093e\u0926": "dhanyavaad",
}


def _romanize(word):
    if word in _COMMON:
        return _COMMON[word]
    parts = []
    for char in word:
        if char in _CONSONANTS:
            parts.append([char, _CONSONANTS[char], "a", True])
        elif char in _VOWELS:
            parts.append([char, "", _VOWELS[char], False])
        elif char in _MARKS and parts and parts[-1][3]:
            parts[-1][2:] = [_MARKS[char], False]
        elif char == "\u094d" and parts and parts[-1][3]:
            parts[-1][2:] = ["", False]
        elif char == "\u093c" and parts:
            parts[-1][1] = _NUKTA.get(parts[-1][0], parts[-1][1])
        elif char in "\u0901\u0902\u0903":
            nasal = "h" if char == "\u0903" else "n"
            if parts:
                parts[-1][2] += nasal
                parts[-1][3] = False
        elif "\u0966" <= char <= "\u096f":
            parts.append([char, str(ord(char) - 0x966), "", False])
        elif char in _MARKS:
            parts.append([char, "", _MARKS[char], False])
        elif char not in "\u093c\u094d":
            parts.append([char, f"u{ord(char):04x}", "", False])
    if len(parts) > 1 and parts[-1][3]:
        parts[-1][2] = ""
    for index in range(len(parts) - 2, 0, -1):
        if parts[index][3] and parts[index - 1][2] and parts[index + 1][2]:
            parts[index][2] = ""
    return "".join(onset + vowel for _, onset, vowel, _ in parts)


_cached_word = lru_cache(maxsize=2048)(_romanize)


def _replace_run(match):
    run = match[0]
    known = _COMMON.get(run)
    if known is not None:
        return known
    if "\u0964" in run or "\u0965" in run:
        return "".join("." if part == "\u0964" else ".." if part == "\u0965" else _cached_word(part)
                       for part in re.split(r"([\u0964\u0965])", run))
    return _cached_word(run) if len(run) <= 64 else _romanize(run)


def edits(text):
    """Yield replacements with source offsets, preserving marked-up spans."""
    if not _RUN.search(text):
        return
    bounds = []
    if _PROTECTION_MARKER.search(text):
        bounds = sorted(_protected_ranges(text) + [m.span() for m in _MARKDOWN.finditer(text)])
    start = 0
    for left, right in chain(bounds, ((len(text), len(text)),)):
        if left > start:
            for match in _RUN.finditer(text, start, left):
                yield match.start(), match.end(), _replace_run(match)
        start = max(start, right)


def text(value):
    if not isinstance(value, str) or not _RUN.search(value):
        return value
    if not _PROTECTION_MARKER.search(value):
        return _RUN.sub(_replace_run, value)
    parts = []
    position = 0
    for start, end, replacement in edits(value):
        parts.extend((value[position:start], replacement))
        position = end
    return "".join(parts + [value[position:]]) if parts else value


def _string_edits(value):
    stripped = value.lstrip(" \t\r\n")
    if stripped.startswith(("{", "[", '"')):
        try:
            json.loads(value)
        except ValueError:
            pass
        else:
            yield from _json_edits(value)
            return
    # A value can contain JSON alongside prose or inside a code fence.
    embedded = _json_ranges(value) if "{" in value or "[" in value else ()
    position = 0
    for start, end in embedded:
        for match in _RUN.finditer(value, position, start):
            yield match.start(), match.end(), _replace_run(match)
        for left, right, replacement in _json_edits(value[start:end]):
            yield start + left, start + right, replacement
        position = end
    for match in _RUN.finditer(value, position):
        yield match.start(), match.end(), _replace_run(match)


def _json_edits(source):
    for token in _JSON_STRING.finditer(source):
        if not _STRING_HINT.search(source, token.start(), token.end()):
            continue
        literal = token[0]
        value = json.loads(literal)
        if _JSON_MEMBER.match(source, token.end()):
            if _RUN.search(value):
                raise ValueError("Cannot transliterate a Devanagari JSON key without changing the schema")
            continue

        # Map decoded character offsets back to source offsets. Keep escapes
        # outside replaced runs intact, including escaped JSON within strings.
        offset = token.start() + 1
        extra = 0
        escapes = iter(_JSON_ESCAPE.finditer(literal, 1, len(literal) - 1))
        escape = next(escapes, None)
        for start, end, replacement in _string_edits(value):
            while escape and escape.start() - 1 - extra < start:
                extra += len(escape[0]) - 1
                escape = next(escapes, None)
            raw_start = start + extra
            while escape and escape.start() - 1 - extra < end:
                extra += len(escape[0]) - 1
                escape = next(escapes, None)
            yield offset + raw_start, offset + end + extra, replacement


def transform_request(body):
    """Romanize all JSON string values without rewriting unrelated wire bytes."""
    if not _REQUEST_HINT.search(body):
        return body, False
    try:
        encoding = json.detect_encoding(body)
        source = body.decode(encoding)
        json.loads(source)
    except (ValueError, RecursionError):
        raise ValueError("Expected valid JSON for outgoing Hindi transliteration") from None
    parts = []
    position = 0
    try:
        for start, end, replacement in _json_edits(source):
            parts.extend((source[position:start], replacement))
            position = end
    except RecursionError:
        raise ValueError("JSON nesting is too deep for outgoing Hindi transliteration") from None
    if not parts:
        return body, False
    output = "".join(parts + [source[position:]])
    if _RUN.search(output):
        raise ValueError("Devanagari remains in the outgoing JSON")
    if encoding in ("utf-16", "utf-32"):
        size = 2 if encoding == "utf-16" else 4
        bom = body[:size]
        order = "-le" if bom.startswith(b"\xff") else "-be"
        return bom + output.encode(encoding + order), True
    return output.encode(encoding), True


def _content_fields(container, field):
    value = container.get(field)
    if isinstance(value, str):
        yield container, field
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and item.get("type") in ("text", "input_text", "output_text"):
                yield item, "text"


def _response_fields(obj, kind):
    if not isinstance(obj, dict):
        return
    if kind == "responses":
        items = obj.get("output")
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get("type", "message") == "message":
                    yield from _content_fields(item, "content")
        if isinstance(obj.get("output_text"), str):
            yield obj, "output_text"
    elif kind == "anthropic":
        yield from _content_fields(obj, "content")
    else:
        for choice in obj.get("choices") or []:
            message = choice.get("message") if isinstance(choice, dict) else None
            if isinstance(message, dict):
                yield from _content_fields(message, "content")


def transform_object(obj, kind):
    changed = False
    for holder, key in _response_fields(obj, kind):
        original = holder[key]
        converted = text(original)
        if converted != original:
            holder[key] = converted
            changed = True
    return changed


def transform_body(body, kind):
    if not _WIRE_RUN.search(body):
        return body, False
    try:
        obj = json.loads(body)
    except (ValueError, TypeError):
        return body, False
    if transform_object(obj, kind):
        return json.dumps(obj, ensure_ascii=True).encode(), True
    return body, False


def _event_fields(obj, kind):
    if not isinstance(obj, dict):
        return
    event = obj.get("type")
    if kind == "responses":
        if event == "response.output_text.delta":
            yield (obj.get("output_index"), obj.get("content_index")), obj, "delta"
        elif event == "response.output_text.done":
            yield None, obj, "text"
        elif event in ("response.content_part.added", "response.content_part.done"):
            part = obj.get("part")
            if isinstance(part, dict) and part.get("type") == "output_text":
                yield None, part, "text"
        elif event in ("response.output_item.added", "response.output_item.done"):
            for holder, key in _response_fields({"output": [obj.get("item")]}, kind):
                yield None, holder, key
        else:
            for holder, key in _response_fields(obj.get("response"), kind):
                yield None, holder, key
    elif kind == "openai":
        for choice in obj.get("choices") or []:
            delta = choice.get("delta") if isinstance(choice, dict) else None
            if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                yield (choice.get("index", 0),), delta, "content"


def transform_sse(spool, kind):
    """Transform committed events with complete words and markup across delta boundaries."""
    channels = defaultdict(list)
    tail = b""
    while chunk := spool.read(65536):
        if _WIRE_RUN.search(tail + chunk):
            break
        tail = chunk[-5:]
    else:
        spool.seek(0)
        while chunk := spool.read(65536):
            yield chunk
        return
    spool.seek(0)
    for _, _, obj in _frames(spool):
        for channel, holder, key in _event_fields(obj, kind):
            if channel is not None and isinstance(holder.get(key), str):
                channels[channel].append(holder[key])
    changes = {channel: _DeltaEdits("".join(parts)) for channel, parts in channels.items()}
    channels.clear()
    spool.seek(0)
    for event, data, obj in _frames(spool):
        changed = False
        for channel, holder, key in _event_fields(obj, kind):
            original = holder.get(key)
            if isinstance(original, str):
                value = text(original) if channel is None else changes[channel].transform(original)
                if value != original:
                    holder[key] = value
                    changed = True
        if changed:
            data = json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
        prefix = f"event: {event}\n" if event else ""
        yield (prefix + "".join("data: " + line + "\n" for line in data.split("\n")) + "\n").encode()


def _frames(spool):
    buffer = b""
    while True:
        chunk = spool.read(65536)
        frames, buffer = translate.iter_sse_frames(buffer + (chunk or b"\n\n"))
        for event, data in frames:
            try:
                obj = json.loads(data)
            except (ValueError, TypeError):
                obj = None
            yield event, data, obj
        if not chunk:
            return


class _DeltaEdits:
    def __init__(self, original):
        self.position = 0
        self.pending = iter(edits(original))
        self.change = next(self.pending, None)

    def transform(self, value):
        start = self.position
        end = start + len(value)
        self.position = end
        cursor = start
        parts = []
        while self.change and self.change[0] < end:
            left, right, replacement = self.change
            if left >= start:
                parts.extend((value[cursor-start:left-start], replacement))
            cursor = max(cursor, right)
            if right > end:
                break
            self.change = next(self.pending, None)
        return "".join(parts) + value[cursor-start:]
