#!/usr/bin/env python3
"""A tiny stand-in for the Anthropic/OpenAI APIs, used by the end-to-end test.

It answers /v1/messages with a streaming SSE response that reports token usage, which is exactly
the shape the node's usage scanner looks for, and /__ping so the e2e script can prove which process
owns the port.
"""
import json
import os
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The e2e script starts this fixture on a fixed port and keeps it for the whole run. Before this
# check, a port that was already taken made the fixture die with a traceback that nobody read,
# and the test then passed against whatever stale process owned the port. A fixture that cannot
# bind must fail loudly, so the run is reported as broken instead of green.
USAGE = "usage: fake_upstream.py <port>"


class Server(ThreadingHTTPServer):
    def server_bind(self):
        # Bind explicitly so a port conflict is an error with a clear message, not an OSError
        # traceback from deep inside socketserver. SO_REUSEADDR stays on (http.server's default):
        # it lets a rerun bind over a socket still in TIME_WAIT, and it never lets two listening
        # processes share the port, so a live conflict is still caught here.
        try:
            super().server_bind()
        except OSError as exc:
            print(
                f"fake_upstream: cannot bind 127.0.0.1:{self.server_address[1]}: {exc}",
                file=sys.stderr,
            )
            raise SystemExit(1)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        # Readiness probe used by the e2e script. It proves this process, not a stale one, owns the
        # port: the fixture's pid is returned and the script compares it with the pid it started.
        if self.path == "/__ping":
            payload = json.dumps({"ok": True, "pid": os.getpid()}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.send_header("content-length", "0")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("content-length", 0))
        body = self.rfile.read(length) if length else b"{}"
        try:
            req = json.loads(body or b"{}")
        except Exception:
            req = {}
        model = req.get("model", "claude-sonnet-4-5")

        if self.path.startswith("/v1/messages"):
            if req.get("stream"):
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("cache-control", "no-cache")
                self.send_header("transfer-encoding", "chunked")
                self.end_headers()
                events = [
                    ("message_start", {"type": "message_start", "message": {"id": "msg_1", "model": model,
                        "usage": {"input_tokens": 42, "cache_read_input_tokens": 8}}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "Hello from the shared node."}}),
                    ("message_delta", {"type": "message_delta", "usage": {"output_tokens": 17}}),
                    ("message_stop", {"type": "message_stop"}),
                ]
                for name, payload in events:
                    chunk = f"event: {name}\ndata: {json.dumps(payload)}\n\n".encode()
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                return
            # Echo the headers the upstream actually received. The e2e test asserts that the
            # consumer's network identity (x-forwarded-for and friends) did not survive the tunnel.
            seen = {k.lower(): v for k, v in self.headers.items()}
            payload = json.dumps({
                "id": "msg_1", "type": "message", "role": "assistant", "model": model,
                "content": [{"type": "text", "text": "Hello from the shared node."}],
                "usage": {"input_tokens": 42, "output_tokens": 17},
                "seen_headers": seen,
            }).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if self.path.startswith("/v1/chat/completions"):
            payload = json.dumps({
                "id": "chatcmpl-1", "object": "chat.completion", "model": model,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "pong"},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 5},
            }).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_response(404)
        self.send_header("content-length", "0")
        self.end_headers()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(USAGE, file=sys.stderr)
        raise SystemExit(2)
    port = int(sys.argv[1])
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    Server(("127.0.0.1", port), Handler).serve_forever()
