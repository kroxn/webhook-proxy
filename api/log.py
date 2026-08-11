from http.server import BaseHTTPRequestHandler
import json, os, re, time, requests

MAX_FIELDS, MAX_NAME, MAX_VALUE = 10, 256, 1024
MENTION_RE = re.compile(r"@(everyone|here)|<@[!&]?\d+>", re.IGNORECASE)

def simple_hash(s):
    h = 0
    for ch in s:
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    return h

def defang(s):
    if not isinstance(s, str):
        s = str(s)
    return MENTION_RE.sub("[ping removed]", s)

def sanitize(payload):
    # rebuild from scratch: only the text inside known fields is kept
    if not isinstance(payload, dict):
        return None
    embeds_in = payload.get("embeds")
    if not isinstance(embeds_in, list) or not embeds_in:
        return None
    e = embeds_in[0]
    if not isinstance(e, dict):
        return None
    fields = []
    for f in (e.get("fields") or [])[:MAX_FIELDS]:
        if isinstance(f, dict):
            fields.append({
                "name":   defang(f.get("name", "?"))[:MAX_NAME],
                "value":  defang(f.get("value", "?"))[:MAX_VALUE],
                "inline": bool(f.get("inline", False)),
            })
    return {
        "username": "Onyx Logger",
        "allowed_mentions": {"parse": []},
        "embeds": [{"title": "Script Executed", "color": 16777215, "fields": fields}],
    }

class handler(BaseHTTPRequestHandler):
    def _json(self, code, data):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_GET(self):
        self._json(200, {"status": "alive"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > 20000:
            return self._json(413, {"error": "too big"})
        body = self.rfile.read(length).decode("utf-8", "replace")
        ts   = self.headers.get("X-Timestamp")
        sig  = self.headers.get("X-Signature")
        if not (body and ts and sig):
            return self._json(400, {"error": "missing"})
        try:
            if abs(int(time.time()) - int(ts)) > 150:
                return self._json(403, {"error": "expired"})
        except ValueError:
            return self._json(400, {"error": "bad timestamp"})
        if sig != "%08x" % simple_hash(os.environ["WEBHOOK_SECRET"] + ts + body):
            return self._json(403, {"error": "bad signature"})
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return self._json(400, {"error": "bad json"})
        clean = sanitize(payload)
        if clean is None:
            return self._json(400, {"error": "bad shape"})
        try:
            requests.post(os.environ["DISCORD_WEBHOOK"], json=clean, timeout=10)
        except Exception as e:
            return self._json(500, {"error": str(e)})
        return self._json(200, {"status": "ok"})
