"""A local privacy proxy that replaces detected values before forwarding requests.

    python -m execlabshq.exstrip.proxy --port 8787
    export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
    export OPENAI_BASE_URL=http://127.0.0.1:8787/v1

    app ──real text──> proxy ──stand-ins──> provider
    app <──real text── proxy <──stand-ins── provider

It scrubs every text in a request, forwards it, and puts the real values back into the reply,
streamed or not. It only forwards what it can check: an unknown field, unknown content or any
error while scrubbing means nothing is sent.

What the provider still sees: attachments if --allow-attachments is given, the thinking blocks and
server tool records it wrote itself (they hold stand-ins), and whatever the detector misses.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import secrets
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from . import RECALL_BIAS, Pairs
from ._formats import Batch, Rejected, protect_anthropic, protect_openai, restore_anthropic, restore_openai
from ._stream import AnthropicStream, OpenAIStream, rewrite_events

ANTHROPIC_UPSTREAM = "https://api.anthropic.com"
OPENAI_UPSTREAM = "https://api.openai.com"
ROUTES = {"/v1/messages": "anthropic", "/v1/messages/count_tokens": "anthropic", "/v1/chat/completions": "openai"}
MAX_BODY = 32 * 1024 * 1024  # the Messages API's own request size limit
UPSTREAM_TIMEOUT = 600  # seconds of silence; the official SDKs wait as long
REQUEST_HEADERS = {"x-api-key", "authorization", "anthropic-version", "anthropic-beta", "openai-organization",
                   "openai-project", "idempotency-key"}
RESPONSE_HEADERS = {"content-type", "request-id", "x-request-id", "retry-after", "x-should-retry"}
RESPONSE_PREFIXES = ("anthropic-ratelimit-", "x-ratelimit-")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect could carry the API key and the request to another host.
    def redirect_request(self, *args):
        return None


def _upstream(url: str) -> str:
    """Only https, or http to this machine: the request carries an API key."""
    parts = urlsplit(url)
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1")):
        return url.rstrip("/")
    raise ValueError(f"the upstream must use https (http only for localhost): {url}")


def _opener(url: str) -> urllib.request.OpenerDirector:
    handlers: list = [_NoRedirect]
    if urlsplit(url).scheme == "http":  # this machine: an HTTP proxy from the environment must not get it
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int = 8787, anthropic_upstream: str = ANTHROPIC_UPSTREAM,
                 openai_upstream: str = OPENAI_UPSTREAM, *, bias: float = RECALL_BIAS,
                 allow_attachments: bool = False):
        self.upstreams = {"anthropic": _upstream(anthropic_upstream), "openai": _upstream(openai_upstream)}
        self.bias = bias
        self.allow_attachments = allow_attachments
        # One seed per run: stand-ins depend only on the order values appear in, so a longer
        # conversation usually keeps its earlier stand-ins, which keeps prompt caches valid.
        self.seed = secrets.randbits(64)
        self.openers = {api: _opener(url) for api, url in self.upstreams.items()}
        super().__init__(("127.0.0.1", port), _Handler)  # loopback only: requests carry real data
        self.hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}

    def handle_error(self, request, client_address):
        # The default prints a traceback, which could quote request data.
        print(f"error while handling a request: {sys.exc_info()[0].__name__}", file=sys.stderr)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60  # a stalled client cannot hold a thread forever
    server: ProxyServer
    hidden = 0

    def do_POST(self):
        self.hidden = 0
        path, _, query = self.path.partition("?")
        api = ROUTES.get(path)
        # A web page can point its own domain at 127.0.0.1 (DNS rebinding); the Host header shows it.
        if self.headers.get("Host") not in self.server.hosts:
            return self._refuse(403, api, "unexpected Host header")
        if api is None or query not in ("", "beta=true"):
            return self._refuse(404, api, f"the proxy only forwards what it can scrub: {', '.join(ROUTES)}")
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal():
            return self._refuse(411, api, "a Content-Length is required")
        if int(length) > MAX_BODY:
            return self._refuse(413, api, "the request is too large")
        body = self.rfile.read(int(length))
        try:
            request = json.loads(body)
            if not isinstance(request, dict):
                raise Rejected("the request body must be a JSON object")
            pairs = self._protect(api, request)
        except Rejected as error:
            return self._fail(400, api, str(error))
        except BaseException as error:  # fail closed, also on a panic in the Rust code
            return self._fail(400, api, f"could not scrub the request, so nothing was sent ({type(error).__name__})")
        self.hidden = len(pairs)
        self._forward(api, request, pairs)

    def _protect(self, api: str, request: dict) -> Pairs:
        batch = Batch(self.server.allow_attachments)
        (protect_anthropic if api == "anthropic" else protect_openai)(request, batch)
        return batch.scrub(self.server.seed, self.server.bias)

    def _forward(self, api: str, request: dict, pairs: Pairs) -> None:
        # Repeated headers (several anthropic-beta lines) are joined, as HTTP allows.
        headers = {name: ", ".join(self.headers.get_all(name, [])) for name in REQUEST_HEADERS if name in self.headers}
        headers["Content-Type"] = "application/json"
        headers["User-Agent"] = "exstrip-proxy"  # the client's own says more about it than needed
        upstream = urllib.request.Request(self.server.upstreams[api] + self.path, json.dumps(request).encode(),
                                          headers, method="POST")
        try:
            reply = self.server.openers[api].open(upstream, timeout=UPSTREAM_TIMEOUT)
        except urllib.error.HTTPError as error:
            if 300 <= error.code < 400:
                return self._fail(502, api, "the provider tried to redirect")
            reply = error  # the provider's own error is passed on like any reply
        except (OSError, http.client.HTTPException) as error:
            return self._fail(502, api, f"could not reach the provider: {error}")
        except ValueError:  # a header value http.client will not send; its message would hold the key
            return self._fail(400, api, "a request header is not valid")
        with reply:
            if reply.headers.get_content_type() == "text/event-stream":
                self._relay_stream(api, reply, pairs)
            else:
                self._relay(api, reply, pairs)

    def _relay(self, api: str, reply, pairs: Pairs) -> None:
        try:
            body = reply.read()
        except (OSError, http.client.HTTPException):
            return self._fail(502, api, "the provider's reply broke off")
        try:
            payload = json.loads(body)
            (restore_anthropic if api == "anthropic" else restore_openai)(payload, pairs)
            body = json.dumps(payload).encode()
        except (ValueError, KeyError, TypeError, AttributeError):
            pass  # not the expected shape: hand it over as it came, with stand-ins at worst
        self._send_head(reply.status, reply.headers)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _relay_stream(self, api: str, reply, pairs: Pairs) -> None:
        translator = AnthropicStream(pairs) if api == "anthropic" else OpenAIStream(pairs)
        chunked = self.request_version == "HTTP/1.1"
        self._send_head(reply.status, reply.headers)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.close_connection = True
        self.end_headers()
        try:
            for event in rewrite_events(reply, translator):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(event), event) if chunked else event)
            if chunked:
                self.wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException):
            # The client left or the provider's stream broke: without the last chunk the client
            # sees a truncated reply, not a complete one.
            self.close_connection = True

    def _send_head(self, status: int, headers) -> None:
        self.send_response(status)
        for name, value in headers.items():
            if name.lower() in RESPONSE_HEADERS or name.lower().startswith(RESPONSE_PREFIXES):
                self.send_header(name, value)

    def _refuse(self, status: int, api: str | None, message: str) -> None:
        """An error before the body was read: the connection cannot be reused."""
        self.close_connection = True
        self._fail(status, api, message)

    def _fail(self, status: int, api: str | None, message: str) -> None:
        """An error of the proxy itself, shaped like the API's so that SDKs report it."""
        kind = "invalid_request_error" if status < 500 else "api_error"
        payload: dict[str, Any]
        if api == "openai":
            payload = {"error": {"message": message, "type": kind, "param": None, "code": None}}
        else:
            payload = {"type": "error", "error": {"type": kind, "message": message}}
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # Log the outcome and how much was hidden; never bodies, keys or query strings.
    def log_request(self, code="-", size="-"):
        status = getattr(code, "value", code)
        path = getattr(self, "path", "").partition("?")[0]  # not set if the request line was bad
        path = path if path.isprintable() else "?"
        print(f"{self.command} {path} {status}, {self.hidden} hidden", file=sys.stderr)

    def log_message(self, format, *args):
        pass  # the default logs raw request lines


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="execlabshq.exstrip.proxy", description=__doc__.split("\n")[0])
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--anthropic-upstream", default=ANTHROPIC_UPSTREAM)
    parser.add_argument("--openai-upstream", default=OPENAI_UPSTREAM)
    parser.add_argument("--bias", type=float, default=RECALL_BIAS, help="higher hides more (default %(default)s)")
    parser.add_argument("--allow-attachments", action="store_true", help="forward images and files unscrubbed")
    args = parser.parse_args(argv)
    with ProxyServer(args.port, args.anthropic_upstream, args.openai_upstream, bias=args.bias,
                     allow_attachments=args.allow_attachments) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        print(f"ExStrip privacy proxy on {url}\n  ANTHROPIC_BASE_URL={url}\n  OPENAI_BASE_URL={url}/v1",
              file=sys.stderr)
        if urllib.request.getproxies().get("http") and not urllib.request.proxy_bypass("127.0.0.1"):
            print("  NO_PROXY=127.0.0.1  # set this for your app, or your HTTP proxy gets the real data",
                  file=sys.stderr)
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()


if __name__ == "__main__":
    main()
