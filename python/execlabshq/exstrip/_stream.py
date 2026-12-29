"""Restoring streamed replies (server-sent events), where a stand-in can be split across pieces."""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Iterator
from typing import IO, Any, Protocol

from . import Pairs, restore
from ._formats import restore_anthropic_citation, restore_error, restore_json


class StreamRestorer:
    """`restore` for text that arrives in pieces. Each piece is released up to the last point
    where no stand-in can still be running, so only a tail that may be one is held back."""

    def __init__(self, pairs: Pairs):
        self.pairs = pairs
        # Full stand-ins and their words, which `restore` also replaces on their own.
        keys = {key for stand_in, _ in pairs for key in (stand_in, *stand_in.split(" ")) if key}
        self.by_first: dict[str, list[str]] = {}
        for key in keys:
            self.by_first.setdefault(key[0], []).append(key)
        self.longest = max(map(len, keys), default=0)
        self.held = ""

    def feed(self, piece: str) -> str:
        text = self.held + piece
        # Cuts more than a stand-in before the old end were ruled out by earlier pieces for good.
        cut = self._safe_cut(text, len(self.held) - self.longest) if self.longest else len(text)
        self.held = text[cut:]
        return restore(text[:cut], self.pairs) if cut else ""

    def flush(self) -> str:
        text, self.held = self.held, ""
        return restore(text, self.pairs) if text else ""

    def _safe_cut(self, text: str, floor: int) -> int:
        # Only cut after a space or punctuation: `restore` replaces whole words only, so a cut
        # inside a word would change what counts as a whole word.
        for cut in range(len(text), max(floor, 0), -1):
            if not _in_word(text[cut - 1]) and not self._straddles(text, cut):
                return cut
        return 0

    def _straddles(self, text: str, cut: int) -> bool:
        """Whether a stand-in may start before `cut` and end after it."""
        for start in range(max(0, cut - self.longest + 1), cut):
            for key in self.by_first.get(text[start], ()):
                if len(key) > cut - start and key.startswith(text[start : start + len(key)]):
                    return True
        return False


def _in_word(char: str) -> bool:
    # Combining marks count: they belong to the letter before them.
    return char.isalnum() or unicodedata.category(char).startswith("M")


class Translator(Protocol):
    """Rewrites the events of one streamed reply."""

    def handle(self, payload: dict) -> list[dict]: ...
    def end(self) -> list[dict]: ...


class AnthropicStream:
    def __init__(self, pairs: Pairs):
        self.pairs = pairs
        self.texts: dict[int, StreamRestorer] = {}  # content block index -> restorer
        self.inputs: dict[int, list[str]] = {}  # content block index -> pieces of a tool input

    def handle(self, event: dict) -> list[dict]:
        kind = event.get("type")
        index: Any = event.get("index")  # only block events have one
        if kind == "content_block_start":
            block = event["content_block"]
            if block.get("type") == "text":
                self.texts[index] = StreamRestorer(self.pairs)
                block["text"] = self.texts[index].feed(block.get("text") or "")
            elif block.get("type") == "tool_use":
                self.inputs[index] = []
        elif kind == "content_block_delta":
            delta = event["delta"]
            if delta.get("type") == "text_delta" and index in self.texts:
                delta["text"] = self.texts[index].feed(delta["text"])
                return [event] if delta["text"] else []
            if delta.get("type") == "input_json_delta" and index in self.inputs:
                # Restored once complete: a real value with a quote in it must not break the JSON.
                self.inputs[index].append(delta["partial_json"])
                return []
            if delta.get("type") == "citations_delta":
                restore_anthropic_citation(delta["citation"], self.pairs)
        elif kind == "content_block_stop":
            return [*self._held(index), event]
        elif kind == "message_delta" and isinstance(event.get("delta", {}).get("stop_sequence"), str):
            event["delta"]["stop_sequence"] = restore(event["delta"]["stop_sequence"], self.pairs)
        elif kind == "error":
            restore_error(event, self.pairs)
        return [event]

    def _held(self, index: int) -> list[dict]:
        """The last delta of a block: what is still held back."""
        if index in self.texts:
            delta = {"type": "text_delta", "text": self.texts.pop(index).flush()}
        elif index in self.inputs:
            raw = "".join(self.inputs.pop(index))
            delta = {"type": "input_json_delta", "partial_json": restore_json(raw, self.pairs) if raw else ""}
        else:
            return []
        if not (delta.get("text") or delta.get("partial_json")):
            return []
        return [{"type": "content_block_delta", "index": index, "delta": delta}]

    def end(self) -> list[dict]:
        return []  # every block is closed by its content_block_stop


class OpenAIStream:
    def __init__(self, pairs: Pairs):
        self.pairs = pairs
        self.texts: dict[tuple[int, str], StreamRestorer] = {}  # (choice, "content" or "refusal")
        # (choice, tool call index, or -1 for the old function_call) -> pieces of the arguments
        self.arguments: dict[tuple[int, int], list[str]] = {}
        self.last: dict = {}  # the latest chunk, whose id and model synthesised chunks reuse

    def handle(self, chunk: dict) -> list[dict]:
        self.last = chunk
        for choice in chunk.get("choices") or []:
            index, delta = choice.get("index", 0), choice.get("delta") or {}
            for field in ("content", "refusal"):
                if isinstance(delta.get(field), str):
                    restorer = self.texts.setdefault((index, field), StreamRestorer(self.pairs))
                    delta[field] = restorer.feed(delta[field])
            for call in delta.get("tool_calls") or []:
                self._collect(index, call.get("index", 0), call.get("function"))
            self._collect(index, -1, delta.get("function_call"))
            if choice.get("finish_reason"):
                # Into this chunk's own delta, after any text it carries: order must hold.
                choice["delta"] = _append(delta, self._held(index))
        restore_error(chunk, self.pairs)
        return [chunk]

    def _collect(self, choice: int, call: int, function: dict | None) -> None:
        if function and function.get("arguments"):
            self.arguments.setdefault((choice, call), []).append(function["arguments"])
            function["arguments"] = ""

    def _held(self, choice: int) -> dict:
        """A delta with everything still held back for one choice."""
        delta: dict = {}
        for field in ("content", "refusal"):
            restorer = self.texts.pop((choice, field), None)
            if restorer and (text := restorer.flush()):
                delta[field] = text
        for key in sorted(k for k in self.arguments if k[0] == choice):
            arguments = restore_json("".join(self.arguments.pop(key)), self.pairs)
            if key[1] < 0:
                delta["function_call"] = {"arguments": arguments}
            else:
                delta.setdefault("tool_calls", []).append({"index": key[1], "function": {"arguments": arguments}})
        return delta

    def end(self) -> list[dict]:
        """Chunks for choices that never finished: called before [DONE]."""
        meta = {k: v for k, v in self.last.items() if k not in ("choices", "usage", "obfuscation")}
        choices = sorted({choice for choice, _ in [*self.texts, *self.arguments]})
        held = [(choice, self._held(choice)) for choice in choices]
        return [{**meta, "choices": [{"index": choice, "delta": delta, "finish_reason": None}]}
                for choice, delta in held if delta]


def _append(delta: dict, held: dict) -> dict:
    """`held` added after `delta`: text is concatenated and tool call entries are appended."""
    for key, value in held.items():
        if key == "tool_calls":
            delta["tool_calls"] = [*(delta.get("tool_calls") or []), *value]
        elif key == "function_call":
            delta["function_call"] = {**(delta.get("function_call") or {}), **value}
        else:
            delta[key] = (delta.get(key) or "") + value
    return delta


def rewrite_events(stream: IO[bytes], translator: Translator) -> Iterator[bytes]:
    """The server-sent events of `stream`, each rewritten by the translator. Events it does not
    understand are passed on as they came; they hold stand-ins at worst."""
    for raw, named, data in _read_events(stream):
        if data == "[DONE]":
            for event in translator.end():
                yield _encode(event, named=False)
            yield raw
            continue
        try:
            payload = json.loads(data) if data else None
            events = translator.handle(payload) if isinstance(payload, dict) else None
        except (ValueError, KeyError, TypeError, AttributeError):  # not the shape expected
            events = None
        if events is None:
            yield raw
        else:
            for event in events:
                yield _encode(event, named)


def _read_events(stream: IO[bytes]) -> Iterator[tuple[bytes, bool, str]]:
    """(raw bytes, whether it has an "event:" line, data) for each event."""
    lines: list[bytes] = []
    data: list[str] = []
    named = False
    for line in iter(stream.readline, b""):
        lines.append(line)
        if line in (b"\n", b"\r\n"):
            yield b"".join(lines), named, "\n".join(data)
            lines, named, data = [], False, []
            continue
        field, _, value = line.decode("utf-8", errors="replace").rstrip("\r\n").partition(":")
        if field == "event":
            named = True
        elif field == "data":
            data.append(value.removeprefix(" "))
    if lines:  # a stream cut mid-event
        yield b"".join(lines), named, "\n".join(data)


def _encode(payload: dict, named: bool) -> bytes:
    head = f"event: {payload.get('type')}\n" if named else ""
    return f"{head}data: {json.dumps(payload, separators=(',', ':'))}\n\n".encode()
