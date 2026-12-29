"""The proxy between a real SDK client and a fake provider on localhost that echoes what it got,
so everything the client sees must have gone through the stand-ins and back."""

import http.client
import json
import random
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from execlabshq import exstrip
from execlabshq.exstrip._stream import OpenAIStream, StreamRestorer
from execlabshq.exstrip.proxy import ProxyServer

TICKET = 'Hi, this is Priya Nair (priya.nair@acme.in). She said "call +91 98765 43210".'
SECRETS = ["Priya", "Nair", "priya.nair@acme.in", "98765 43210"]


def pieces(text, seed=0):
    """The text cut into pieces of one to three characters, to split every stand-in."""
    rng, at = random.Random(seed), 0
    while at < len(text):
        step = rng.randint(1, 3)
        yield text[at : at + step]
        at += step


def last_user_text(body):
    content = body["messages"][-1]["content"]
    return content if isinstance(content, str) else next(b["text"] for b in content if b["type"] == "text")


class FakeProvider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # close-delimited bodies are enough for a fake

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append((self.path, dict(self.headers), body))
        if body["model"] == "redirect":
            self.send_response(307)
            self.send_header("location", self.path)
            self.send_header("content-length", "0")
            self.end_headers()
        elif body["model"] == "overloaded":
            self.reply(429, {"type": "error", "error": {"type": "rate_limit_error",
                                                        "message": f"too busy for {last_user_text(body)}"}})
        elif self.path.startswith("/v1/messages/count_tokens"):
            self.reply(200, {"input_tokens": 7})
        elif self.path.startswith("/v1/messages"):
            self.anthropic(body)
        else:
            self.openai(body)

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("retry-after", "7")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def start_stream(self):
        self.send_response(200)
        self.send_header("content-type", "text/event-stream; charset=utf-8")
        self.end_headers()

    def event(self, payload, name=None):
        head = f"event: {name}\n" if name else ""
        self.wfile.write(f"{head}data: {payload if isinstance(payload, str) else json.dumps(payload)}\n\n".encode())
        self.wfile.flush()

    def anthropic(self, body):
        text = last_user_text(body)
        content = [
            {"type": "thinking", "thinking": f"The user wrote {text}", "signature": "sig"},
            {"type": "text", "text": f"Echo: {text}"},
            {"type": "tool_use", "id": "toolu_1", "name": "reply", "input": {"quote": text, "all": [text]}},
        ]
        message = {"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"],
                   "content": content, "stop_reason": "tool_use", "stop_sequence": None,
                   "usage": {"input_tokens": 1, "output_tokens": 1}}
        if not body.get("stream"):
            return self.reply(200, message)
        self.start_stream()
        self.event({"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
                   "message_start")
        self.event({"type": "ping"}, "ping")
        for index, block in enumerate(content):
            empty = {"thinking": {"type": "thinking", "thinking": "", "signature": ""},
                     "text": {"type": "text", "text": ""},
                     "tool_use": {**block, "input": {}}}[block["type"]]
            self.event({"type": "content_block_start", "index": index, "content_block": empty}, "content_block_start")
            if block["type"] == "thinking":
                deltas = [{"type": "thinking_delta", "thinking": p} for p in pieces(block["thinking"])]
                deltas.append({"type": "signature_delta", "signature": "sig"})
            elif block["type"] == "text":
                deltas = [{"type": "text_delta", "text": p} for p in pieces(block["text"])]
            else:
                deltas = [{"type": "input_json_delta", "partial_json": p} for p in pieces(json.dumps(block["input"]))]
            for delta in deltas:
                self.event({"type": "content_block_delta", "index": index, "delta": delta}, "content_block_delta")
            self.event({"type": "content_block_stop", "index": index}, "content_block_stop")
        self.event({"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None},
                    "usage": {"output_tokens": 5}}, "message_delta")
        self.event({"type": "message_stop"}, "message_stop")

    def openai(self, body):
        text = last_user_text(body)
        arguments = json.dumps({"quote": text})
        if not body.get("stream"):
            call = {"id": "call_1", "type": "function", "function": {"name": "reply", "arguments": arguments}}
            return self.reply(200, {"id": "c1", "object": "chat.completion", "created": 0, "model": body["model"],
                                    "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                                        "role": "assistant", "content": f"Echo: {text}", "tool_calls": [call]}}]})
        self.start_stream()

        def chunk(delta, finish=None):
            self.event({"id": "c1", "object": "chat.completion.chunk", "created": 0, "model": body["model"],
                        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})

        chunk({"role": "assistant", "content": ""})
        for piece in pieces(f"Echo: {text}"):
            chunk({"content": piece})
        chunk({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                               "function": {"name": "reply", "arguments": ""}}]})
        for piece in pieces(arguments):
            chunk({"tool_calls": [{"index": 0, "function": {"arguments": piece}}]})
        chunk({}, "tool_calls")
        self.event("[DONE]")

    def log_message(self, *args):
        pass


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def provider():
    server = serve(ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider))
    server.seen = []
    yield server
    server.shutdown()


@pytest.fixture
def proxy(provider):
    upstream = f"http://127.0.0.1:{provider.server_port}"
    server = serve(ProxyServer(0, upstream, upstream))
    server.url = f"http://127.0.0.1:{server.server_port}"
    yield server
    server.shutdown()
    server.server_close()


def assert_nothing_leaked(provider):
    assert provider.seen, "the provider got no request"
    for _, _, body in provider.seen:
        sent = json.dumps(body, ensure_ascii=False)
        assert not [s for s in SECRETS if s in sent], sent


def post(proxy, path, body, **headers):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    request = urllib.request.Request(proxy.url + path, data, {"content-type": "application/json", **headers})
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            return reply.status, dict(reply.headers), reply.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


@pytest.mark.parametrize("stream", [False, True])
def test_anthropic_sdk_round_trip(provider, proxy, capsys, stream):
    anthropic = pytest.importorskip("anthropic")
    client = anthropic.Anthropic(base_url=proxy.url, api_key="sk-test-key", max_retries=0)
    request = {"model": "claude-test", "max_tokens": 100, "system": "You help Priya Nair.",
               "messages": [{"role": "user", "content": TICKET}]}
    if stream:
        with client.messages.stream(**request) as events:
            text = "".join(events.text_stream)
            message = events.get_final_message()
    else:
        message = client.messages.create(**request)
        text = message.content[1].text
    assert text == f"Echo: {TICKET}"
    assert message.content[1].text == f"Echo: {TICKET}"
    assert message.content[2].input == {"quote": TICKET, "all": [TICKET]}
    assert "Priya" not in message.content[0].thinking  # signed by the provider: left as written
    assert_nothing_leaked(provider)
    logs = capsys.readouterr().err
    assert "POST /v1/messages 200" in logs and not [s for s in [*SECRETS, "sk-test-key"] if s in logs]


def test_every_part_of_a_conversation_is_scrubbed(provider, proxy):
    body = {
        "model": "claude-test", "max_tokens": 10,
        "system": [{"type": "text", "text": "Owner: Priya Nair", "cache_control": {"type": "ephemeral"}}],
        "tools": [{"name": "mail", "description": "Mails priya.nair@acme.in",
                   "input_schema": {"type": "object", "properties": {"to": {"enum": ["Priya Nair", "bob"]}}}}],
        "stop_sequences": ["Regards, Priya"],
        "metadata": {"user_id": "priya.nair@acme.in"},
        "messages": [
            {"role": "user", "content": "Mail Priya Nair."},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "mail",
                                                "input": {"to": "Priya Nair", "body": "Call +91 98765 43210"}}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "Sent to Priya"}]},
                {"type": "document", "title": "Priya Nair CV",
                 "source": {"type": "text", "media_type": "text/plain", "data": TICKET}},
                {"type": "text", "text": "Thanks."},
            ]},
        ],
    }
    status, _, _ = post(proxy, "/v1/messages", body)
    assert status == 200
    assert_nothing_leaked(provider)
    sent = provider.seen[0][2]
    stand_in = sent["messages"][1]["content"][0]["input"]["to"]
    assert sent["tools"][0]["input_schema"]["properties"]["to"]["enum"][0] == stand_in  # one value, one stand-in
    assert stand_in in sent["system"][0]["text"] and sent["system"][0]["cache_control"] == {"type": "ephemeral"}


def test_count_tokens_is_scrubbed_too(provider, proxy):
    anthropic = pytest.importorskip("anthropic")
    client = anthropic.Anthropic(base_url=proxy.url, api_key="k", max_retries=0)
    count = client.messages.count_tokens(model="claude-test", messages=[{"role": "user", "content": TICKET}])
    assert count.input_tokens == 7
    assert_nothing_leaked(provider)


@pytest.mark.parametrize("stream", [False, True])
def test_openai_sdk_round_trip(provider, proxy, stream):
    openai = pytest.importorskip("openai")
    client = openai.OpenAI(base_url=f"{proxy.url}/v1", api_key="sk-test-key", max_retries=0)
    messages = [{"role": "user", "name": "Priya", "content": TICKET}]
    if stream:
        content, arguments = "", ""
        for chunk in client.chat.completions.create(model="gpt-test", messages=messages, stream=True):
            delta = chunk.choices[0].delta
            content += delta.content or ""
            arguments += "".join(c.function.arguments or "" for c in delta.tool_calls or [])
    else:
        message = client.chat.completions.create(model="gpt-test", messages=messages).choices[0].message
        content, arguments = message.content, message.tool_calls[0].function.arguments
    assert content == f"Echo: {TICKET}"
    assert json.loads(arguments) == {"quote": TICKET}
    assert_nothing_leaked(provider)
    assert provider.seen[0][2]["messages"][0]["name"] == "participant_1"


def test_anthropic_tool_loop_sends_the_reply_back(provider, proxy):
    anthropic = pytest.importorskip("anthropic")
    client = anthropic.Anthropic(base_url=proxy.url, api_key="k", max_retries=0)
    messages = [{"role": "user", "content": TICKET}]
    first = client.messages.create(model="claude-test", max_tokens=100, messages=messages)
    messages.append({"role": "assistant", "content": first.content})  # as agent loops do
    messages.append({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "toolu_1", "content": "Priya Nair confirmed"},
        {"type": "text", "text": TICKET},
    ]})
    assert client.messages.create(model="claude-test", max_tokens=100, messages=messages).content[1].text
    assert_nothing_leaked(provider)
    # The provider's signed thinking goes back exactly as the provider wrote it.
    said = provider.seen[0][2]["messages"][0]["content"]
    assert provider.seen[1][2]["messages"][1]["content"][0] == {
        "type": "thinking", "thinking": f"The user wrote {said}", "signature": "sig"}


def test_openai_tool_loop_sends_the_reply_back(provider, proxy):
    openai = pytest.importorskip("openai")
    client = openai.OpenAI(base_url=f"{proxy.url}/v1", api_key="k", max_retries=0)
    messages = [{"role": "user", "content": TICKET}]
    reply = client.chat.completions.create(model="gpt-test", messages=messages).choices[0].message
    messages += [reply, {"role": "tool", "tool_call_id": "call_1", "content": "Priya Nair confirmed"},
                 {"role": "user", "content": TICKET}]
    assert client.chat.completions.create(model="gpt-test", messages=messages).choices[0].message.content
    assert_nothing_leaked(provider)


def test_held_text_keeps_its_place_in_a_finishing_chunk():
    _, pairs = exstrip.protect("Priya Nair", seed=2)
    stream = OpenAIStream(pairs)
    stand_in = pairs[0][0]
    chunk = {"choices": [{"index": 0, "delta": {"content": f"Hi {stand_in}"}, "finish_reason": "stop"}]}
    [out] = stream.handle(chunk)
    assert out["choices"][0]["delta"]["content"] == "Hi Priya Nair"


def test_provider_errors_come_back_restored(provider, proxy):
    status, headers, body = post(proxy, "/v1/messages",
                                 {"model": "overloaded", "max_tokens": 1,
                                  "messages": [{"role": "user", "content": TICKET}]})
    assert status == 429 and headers["retry-after"] == "7"
    assert json.loads(body)["error"]["message"] == f"too busy for {TICKET}"
    assert_nothing_leaked(provider)


IMAGE = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGk="}}


@pytest.mark.parametrize("path, body", [
    ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": [IMAGE]}]}),
    ("/v1/messages", {"model": "m", "messages": [], "future_field": TICKET}),
    ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": [{"type": "new_kind"}]}]}),
    ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": 42}]}),
    ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": "hi", "note": TICKET}]}),
    ("/v1/messages", {"model": "m", "messages": [], "tools": TICKET}),
    ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": [
        {"type": "text", "text": "hi", "note": TICKET}]}]}),
    ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": [
        {"type": "document", "source": {"type": "text", "data": "hi", "summary": TICKET}}]}]}),
    ("/v1/chat/completions", {"model": "m", "messages": [{"role": "assistant", "tool_calls": [
        {"id": "c", "type": "function", "function": {"name": "f", "arguments": "{}", "note": TICKET}}]}]}),
    ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": "\ud800 Priya"}]}),
    ("/v1/messages", b'{"messages": ['),
    ("/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}]}]}),
])
def test_nothing_is_sent_when_it_cannot_be_scrubbed(provider, proxy, path, body):
    status, _, reply = post(proxy, path, body)
    assert status == 400, reply
    assert provider.seen == []
    assert b"Priya" not in reply


def test_example_values_are_scrubbed_wherever_they_nest(provider, proxy):
    schema = {"type": "object", "properties": {
        "default": {"type": "string", "description": "Mail for Priya Nair"},
        "contact": {"type": "object", "default": {"mail": "priya.nair@acme.in"},
                    "examples": [{"phone": "+91 98765 43210"}]}}}
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"name": "f", "input_schema": schema,
                       "input_examples": [{"contact": {"mail": "priya.nair@acme.in"}}]}],
            "fallbacks": [{"model": "m2", "output_config": {"format": {"type": "json_schema", "schema": {
                "type": "string", "description": "Priya Nair's phone, +91 98765 43210"}}}}]}
    assert post(proxy, "/v1/messages", body)[0] == 200
    assert_nothing_leaked(provider)
    sent = provider.seen[0][2]["tools"][0]["input_schema"]["properties"]
    assert set(sent) == {"default", "contact"} and sent["default"]["type"] == "string"


def test_output_only_fields_of_an_echoed_reply_are_dropped(provider, proxy):
    reply = {"role": "assistant", "content": "Hello", "audio": {"id": "a1", "data": "x", "transcript": TICKET},
             "annotations": [{"type": "url_citation", "url_citation": {"title": TICKET, "url": "https://x"}}]}
    body = {"model": "m", "messages": [reply, {"role": "user", "content": "hi"}]}
    assert post(proxy, "/v1/chat/completions", body)[0] == 200
    assert provider.seen[0][2]["messages"][0] == {"role": "assistant", "content": "Hello", "audio": {"id": "a1"}}


def test_redirects_are_not_followed(provider, proxy):
    body = {"model": "redirect", "max_tokens": 1, "messages": [{"role": "user", "content": "hi"}]}
    status, _, reply = post(proxy, "/v1/messages", body, **{"x-api-key": "sk-test-key"})
    assert status == 502 and b"redirect" in reply
    assert len(provider.seen) == 1


def test_only_needed_headers_reach_the_provider(provider, proxy):
    body = {"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": "hi"}]}
    post(proxy, "/v1/messages?beta=true", body, **{
        "x-api-key": "k", "anthropic-version": "2023-06-01", "anthropic-beta": "some-beta-2026-01-01",
        "cookie": "session=1", "user-agent": "app (priya)", "x-stainless-os": "Linux"})
    assert provider.seen[0][0] == "/v1/messages?beta=true"
    sent = {name.lower(): value for name, value in provider.seen[0][1].items()}
    assert sent["x-api-key"] == "k" and sent["anthropic-beta"] == "some-beta-2026-01-01"
    assert sent["user-agent"] == "exstrip-proxy"
    assert "cookie" not in sent and "x-stainless-os" not in sent


def test_a_localhost_upstream_is_not_sent_to_an_http_proxy(provider, monkeypatch):
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")  # nothing listens there
    server = serve(ProxyServer(0, f"http://127.0.0.1:{provider.server_port}"))
    body = json.dumps({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": "hi"}]})
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=30)
    connection.request("POST", "/v1/messages", body)
    assert connection.getresponse().status == 200
    server.shutdown()
    server.server_close()


def test_attachments_pass_only_when_allowed(provider, proxy):
    proxy.allow_attachments = True
    content = [IMAGE, {"type": "text", "text": "x"}]
    status, _, _ = post(proxy, "/v1/messages", {"model": "m", "messages": [{"role": "user", "content": content}]})
    assert status == 200 and provider.seen[0][2]["messages"][0]["content"][0] == IMAGE


def test_other_hosts_and_paths_are_refused(provider, proxy):
    assert post(proxy, "/v1/messages", {}, Host="evil.example")[0] == 403
    assert post(proxy, "/v1/messages/batches", {})[0] == 404
    assert post(proxy, "/v1/responses", {})[0] == 404
    assert provider.seen == []


def test_upstream_must_be_https():
    with pytest.raises(ValueError):
        ProxyServer(0, "http://api.example.com")


def test_pieces_restore_like_the_whole():
    _, pairs = exstrip.protect(TICKET, seed=5)
    reply = " ".join(f"{stand_in}, {stand_in.split(' ')[0]}'s ({stand_in}x)." for stand_in, _ in pairs)
    # A run without any place to cut, longer than a stand-in, and names right after it.
    reply += " " + "e\u0301word" * 30 + " " + " ".join(stand_in for stand_in, _ in pairs)
    for seed in range(200):
        restorer = StreamRestorer(pairs)
        out = "".join(restorer.feed(p) for p in pieces(reply, seed)) + restorer.flush()
        assert out == exstrip.restore(reply, pairs), seed
