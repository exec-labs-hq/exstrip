"""Where the text lives in Anthropic Messages and OpenAI Chat Completions requests and replies.

Requests: every string that can carry user data is collected and all of them are scrubbed as one
document, so one value gets one stand-in across the whole conversation. Anything unknown is
refused, so a new kind of content cannot slip through unscrubbed.

Replies: the stand-ins are put back, except in what the provider signed or recorded itself
(thinking, its server tools). That only ever held stand-ins and is sent back as it came.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from . import Pairs, protect_many, restore


class Rejected(ValueError):
    """The request holds something that cannot be scrubbed, so nothing is sent."""


ATTACHMENT = "images, files and audio cannot be scrubbed (--allow-attachments forwards them unchanged)"
# In tool definitions and JSON schemas: the text people write, and example values. Names, types and
# patterns stay, or the request would break.
TEXT_KEYS = {"description", "title", "instructions"}
VALUE_KEYS = {"enum", "const", "default", "examples", "input_examples"}
# The keys inside these are property names, so a "title" or "default" there is not one of the above.
NAME_MAPS = {"properties", "patternProperties", "$defs", "definitions"}


class Batch:
    """The strings of one request that need scrubbing, each remembered with where it lives."""

    def __init__(self, allow_attachments: bool = False):
        self.allow_attachments = allow_attachments
        self.places: list[tuple[Any, str | int]] = []  # (the dict or list holding it, where)
        self.after: list[Callable[[], None]] = []
        self.participants: dict[str, str] = {}  # OpenAI participant name -> placeholder

    def text(self, holder: Any, key: str | int) -> None:
        """holder[key] is text. Absent or null is fine, anything else is refused."""
        value = holder.get(key) if isinstance(holder, dict) else holder[key]
        if isinstance(value, str):
            if value:
                self.places.append((holder, key))
        elif value is not None:
            raise Rejected(f"expected text in {key!r}")

    def values(self, value: Any) -> None:
        """Every string inside a JSON value, such as the input of a tool call."""
        items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
        for key, item in items:
            if isinstance(item, str):
                self.text(value, key)
            else:
                self.values(item)

    def values_of(self, holder: dict, key: str) -> None:
        """holder[key] is a string or holds strings, such as stop sequences or metadata."""
        if isinstance(holder.get(key), str):
            self.text(holder, key)
        else:
            self.values(holder.get(key))

    def schema(self, value: Any) -> None:
        """The human-written strings of tool definitions, output schemas and edit instructions."""
        if isinstance(value, list):
            for item in value:
                self.schema(item)
        elif isinstance(value, dict):
            for key, item in value.items():
                if key in NAME_MAPS and isinstance(item, dict):
                    for subschema in item.values():
                        self.schema(subschema)
                elif key in VALUE_KEYS:
                    self.values_of(value, key)
                elif key in TEXT_KEYS and isinstance(item, str):
                    self.text(value, key)
                else:
                    self.schema(item)

    def json_text(self, holder: dict, key: str) -> None:
        """A JSON document inside a string (OpenAI tool arguments): its values, not its syntax."""
        raw: Any = holder.get(key)
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            self.text(holder, key)  # not JSON (the model can write broken JSON): scrub it as text
            return
        if not isinstance(parsed, (dict, list)):
            self.text(holder, key)
            return
        self.values(parsed)
        self.after.append(lambda: holder.__setitem__(key, json.dumps(parsed, ensure_ascii=False)))

    def participant(self, name: Any) -> str:
        """A participant name is often the person's name, and must stay a valid identifier."""
        if not isinstance(name, str):
            raise Rejected("expected a string in 'name'")
        return self.participants.setdefault(name, f"participant_{len(self.participants) + 1}")

    def attachment(self) -> None:
        if not self.allow_attachments:
            raise Rejected(ATTACHMENT)

    def scrub(self, seed: int, bias: float) -> Pairs:
        """Replaces every collected string by its safe form and returns the pairs to restore."""
        texts = [holder[key] for holder, key in self.places]
        safe, pairs = protect_many(texts, seed=seed, bias=bias)
        for (holder, key), text in zip(self.places, safe, strict=True):
            holder[key] = text
        for finish in self.after:  # JSON strings are written back once their values are safe
            finish()
        return pairs + [(placeholder, name) for name, placeholder in self.participants.items()]


def _dicts(value: Any, what: str) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise Rejected(f"{what!r} must be a list of objects")
    return value


def _require_known(fields: dict, known: set[str]) -> None:
    unknown = sorted(fields.keys() - known)
    if unknown:
        raise Rejected(f"cannot check {', '.join(map(repr, unknown))} for personal data")


def _object(value: Any, what: str, known: set[str]) -> dict:
    if not isinstance(value, dict):
        raise Rejected(f"{what!r} must be an object")
    _require_known(value, known)
    return value


def _container(request: dict, key: str) -> Any:
    """A field whose strings are only partly scrubbed must have the shape that says which."""
    value = request.get(key)
    if value is not None and not isinstance(value, (dict, list)):
        raise Rejected(f"{key!r} must be an object or a list")
    return value


# --- Anthropic Messages (and count_tokens) -------------------------------------------------

ANTHROPIC_SCRUBBED = {"messages", "system", "tools", "stop_sequences", "metadata", "output_config",
                      "context_management", "compaction", "fallbacks"}
# Settings without user text. Not "thread": it keeps history on the server, where the stand-ins
# of earlier turns could not be kept consistent or restored.
ANTHROPIC_PASSED = {"model", "max_tokens", "stream", "temperature", "top_p", "top_k", "thinking", "tool_choice",
                    "cache_control", "service_tier", "speed", "inference_geo", "container", "diagnostics",
                    "fallback_credit_token", "billing_policy", "resumption", "server_timeout_minutes",
                    "user_profile_id", "workspace_id", "mcp_servers"}
ANTHROPIC_MESSAGE = {"role", "content", "clear_at", "output_config"}
# The keys each kind of block may have besides "type" and "cache_control". Any other key would
# be sent without being looked at, so it is refused.
ANTHROPIC_BLOCK_KEYS = {
    "text": {"text", "citations"},
    "tool_use": {"id", "name", "input", "caller", "toolset_name"},
    "tool_result": {"tool_use_id", "content", "is_error", "status", "toolset_name"},
    "search_result": {"source", "title", "content", "citations"},
    "document": {"source", "title", "context", "citations"},
    "tool_addition": {"tool"},
    "tool_removal": {"tool"},
    "image": {"source", "transformations"},
    "container_upload": {"file_id"},
}
CITATION_KEYS = {"type", "cited_text", "document_index", "document_title", "title", "source", "search_result_index",
                 "start_char_index", "end_char_index", "start_page_number", "end_page_number", "start_block_index",
                 "end_block_index", "file_id"}
# Written or signed by the provider from what it was sent, and sent back unchanged.
ANTHROPIC_PROVIDER_BLOCKS = {
    "thinking", "redacted_thinking", "compaction", "fallback", "server_tool_use", "mcp_tool_use", "mcp_tool_result",
    "mcp_tool_listing", "web_search_tool_result", "web_fetch_tool_result", "code_execution_tool_result",
    "bash_code_execution_tool_result", "text_editor_code_execution_tool_result", "tool_search_tool_result",
    "advisor_tool_result", "tool_reference",
}


def protect_anthropic(request: dict, batch: Batch) -> None:
    _require_known(request, ANTHROPIC_SCRUBBED | ANTHROPIC_PASSED)
    _anthropic_content(request, "system", batch)
    for message in _dicts(request.get("messages"), "messages"):
        _require_known(message, ANTHROPIC_MESSAGE)
        batch.schema(message.get("output_config"))
        _anthropic_content(message, "content", batch)
    for key in ("tools", "output_config", "context_management", "compaction"):
        batch.schema(_container(request, key))
    batch.schema(request.get("fallbacks"))  # "default", or models with their own output_config
    for key in ("stop_sequences", "metadata"):
        batch.values_of(request, key)


def _anthropic_content(holder: dict, key: str, batch: Batch) -> None:
    content = holder.get(key)
    if content is None or isinstance(content, str):
        batch.text(holder, key)
        return
    for block in _dicts(content, key):
        kind = block.get("type")
        if kind in ANTHROPIC_BLOCK_KEYS:
            _require_known(block, ANTHROPIC_BLOCK_KEYS[kind] | {"type", "cache_control"})
        if kind == "text":
            batch.text(block, "text")
            for citation in _dicts(block.get("citations") or [], "citations"):
                if citation.get("type") != "web_search_result_location":
                    _require_known(citation, CITATION_KEYS)
                _anthropic_citation(citation, batch.text)
        elif kind == "tool_use":
            batch.values_of(block, "input")
        elif kind == "tool_result":
            _anthropic_content(block, "content", batch)
        elif kind == "search_result":
            batch.text(block, "title")
            batch.text(block, "source")
            _anthropic_content(block, "content", batch)
        elif kind == "document":
            _anthropic_document(block, batch)
        elif kind in ("tool_addition", "tool_removal"):
            batch.schema(block.get("tool"))
        elif kind in ("image", "container_upload"):
            batch.attachment()
        elif kind not in ANTHROPIC_PROVIDER_BLOCKS:
            raise Rejected(f"cannot check {kind!r} content for personal data")


def _anthropic_document(block: dict, batch: Batch) -> None:
    batch.text(block, "title")
    batch.text(block, "context")
    source = block.get("source")
    if not isinstance(source, dict):
        raise Rejected("a document needs a 'source'")
    if source.get("type") == "text":
        _require_known(source, {"type", "media_type", "data"})
        batch.text(source, "data")
    elif source.get("type") == "content":
        _require_known(source, {"type", "content"})
        _anthropic_content(source, "content", batch)
    else:  # base64, url or file: the text inside cannot be read here
        batch.attachment()


def _anthropic_citation(citation: dict, visit: Callable[[dict, str], None]) -> None:
    """Visits the strings of a citation of one of the user's own documents. Web search
    citations quote the web, not the request, so they hold no stand-ins."""
    if citation.get("type") != "web_search_result_location":
        for key in ("cited_text", "document_title", "title", "source"):
            if isinstance(citation.get(key), str):
                visit(citation, key)


def restore_anthropic_citation(citation: dict, pairs: Pairs) -> None:
    _anthropic_citation(citation, lambda holder, key: holder.__setitem__(key, restore(holder[key], pairs)))


def restore_anthropic(reply: dict, pairs: Pairs) -> None:
    for block in reply.get("content") or []:
        if block.get("type") == "text":
            block["text"] = restore(block["text"], pairs)
            for citation in block.get("citations") or []:
                restore_anthropic_citation(citation, pairs)
        elif block.get("type") == "tool_use":
            block["input"] = restore_values(block.get("input"), pairs)
    if isinstance(reply.get("stop_sequence"), str):
        reply["stop_sequence"] = restore(reply["stop_sequence"], pairs)
    restore_error(reply, pairs)


# --- OpenAI Chat Completions ----------------------------------------------------------------

OPENAI_SCRUBBED = {"messages", "tools", "functions", "response_format", "prediction", "stop", "user",
                   "safety_identifier", "prompt_cache_key", "metadata"}
OPENAI_PASSED = {"model", "audio", "frequency_penalty", "function_call", "logit_bias", "logprobs",
                 "max_completion_tokens", "max_tokens", "modalities", "moderation", "n", "parallel_tool_calls",
                 "presence_penalty", "prompt_cache_options", "prompt_cache_retention", "reasoning_effort", "seed",
                 "service_tier", "store", "stream", "stream_options", "temperature", "tool_choice", "top_logprobs",
                 "top_p", "verbosity", "web_search_options"}
# "annotations" and a full "audio" come back when a client appends a reply to the next request.
OPENAI_MESSAGE = {"role", "content", "name", "refusal", "tool_calls", "tool_call_id", "function_call", "audio",
                  "annotations"}
OPENAI_AUDIO = {"id", "data", "expires_at", "transcript"}


def protect_openai(request: dict, batch: Batch) -> None:
    _require_known(request, OPENAI_SCRUBBED | OPENAI_PASSED)
    for message in _dicts(request.get("messages"), "messages"):
        _require_known(message, OPENAI_MESSAGE)
        _openai_content(message, "content", batch)
        batch.text(message, "refusal")
        message.pop("annotations", None)  # only ever an output
        if message.get("audio") is not None:
            # Only the id is an input. The transcript beside it in a reply has the real names.
            message["audio"] = {"id": _object(message["audio"], "audio", OPENAI_AUDIO).get("id")}
        # A "function" message's name is the function's, not a person's.
        if message.get("name") is not None and message.get("role") != "function":
            message["name"] = batch.participant(message["name"])
        for call in _dicts(message.get("tool_calls") or [], "tool_calls"):
            _require_known(call, {"id", "type", "index", "function", "custom"})
            if call.get("function") is not None:
                batch.json_text(_object(call["function"], "function", {"name", "arguments"}), "arguments")
            if call.get("custom") is not None:
                batch.text(_object(call["custom"], "custom", {"name", "input"}), "input")
        if message.get("function_call") is not None:
            function = _object(message["function_call"], "function_call", {"name", "arguments"})
            batch.json_text(function, "arguments")
    for key in ("tools", "functions", "response_format"):
        batch.schema(_container(request, key))
    if request.get("prediction") is not None:
        _openai_content(_object(request["prediction"], "prediction", {"type", "content"}), "content", batch)
    for key in ("stop", "metadata"):
        batch.values_of(request, key)
    for key in ("user", "safety_identifier", "prompt_cache_key"):
        batch.text(request, key)


def _openai_content(holder: dict, key: str, batch: Batch) -> None:
    content = holder.get(key)
    if content is None or isinstance(content, str):
        batch.text(holder, key)
        return
    for part in _dicts(content, key):
        kind = part.get("type")
        if kind in ("text", "refusal"):
            _require_known(part, {"type", kind, "prompt_cache_breakpoint"})
            batch.text(part, kind)
        elif kind in ("image_url", "input_audio", "file"):
            batch.attachment()
        else:
            raise Rejected(f"cannot check {kind!r} content for personal data")


def restore_openai(reply: dict, pairs: Pairs) -> None:
    for choice in reply.get("choices") or []:
        message = choice.get("message") or {}
        content = message.get("content")
        if isinstance(content, str):
            # Web citations point into the text by character position, which restoring shifts.
            for annotation in message.get("annotations") or []:
                cite = annotation.get("url_citation") or {}
                for key in ("start_index", "end_index"):
                    if isinstance(cite.get(key), int):
                        cite[key] = len(restore(content[: cite[key]], pairs))
            message["content"] = restore(content, pairs)
        if isinstance(message.get("refusal"), str):
            message["refusal"] = restore(message["refusal"], pairs)
        for call in message.get("tool_calls") or []:
            if call.get("function"):
                call["function"]["arguments"] = restore_json(call["function"]["arguments"], pairs)
            if call.get("custom"):
                call["custom"]["input"] = restore(call["custom"]["input"], pairs)
        if message.get("function_call"):
            message["function_call"]["arguments"] = restore_json(message["function_call"]["arguments"], pairs)
        audio = message.get("audio") or {}
        if isinstance(audio.get("transcript"), str):
            audio["transcript"] = restore(audio["transcript"], pairs)
    restore_error(reply, pairs)


# --- Shared ----------------------------------------------------------------------------------


def restore_values(value: Any, pairs: Pairs) -> Any:
    """`restore` on every string inside a JSON value."""
    if isinstance(value, str):
        return restore(value, pairs)
    if isinstance(value, dict):
        return {key: restore_values(item, pairs) for key, item in value.items()}
    if isinstance(value, list):
        return [restore_values(item, pairs) for item in value]
    return value


def restore_json(raw: str, pairs: Pairs) -> str:
    """Restores inside a JSON document held in a string. Values are put back after parsing, so a
    real value containing a quote cannot break the JSON; broken JSON gets escaped values."""
    try:
        return json.dumps(restore_values(json.loads(raw), pairs), ensure_ascii=False)
    except ValueError:
        escaped = [(stand_in, json.dumps(real, ensure_ascii=False)[1:-1]) for stand_in, real in pairs]
        return restore(raw, escaped)


def restore_error(reply: dict, pairs: Pairs) -> None:
    """A provider's error can quote the request back."""
    error = reply.get("error")
    if isinstance(error, dict) and isinstance(error.get("message"), str):
        error["message"] = restore(error["message"], pairs)
