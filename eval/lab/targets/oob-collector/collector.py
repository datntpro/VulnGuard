"""oob-collector (P2-11): collector OOB CỤC BỘ của lab — ghi nhận callback của target cho validator SSRF.

KHÔNG phải dịch vụ công khai: chỉ nằm trên lab_net (internal). Mọi path /<token> (hex 16–64) → ghi hit, trả 200 rỗng.
API đọc hit qua GET /__hits/<token> (JSON) — CHỈ khi gửi `Authorization: Bearer $VG_OOB_ADMIN_KEY`, nếu không 404 (key rỗng → luôn 404, fail-closed).
Ghi hit (F6): ngoài token, nếu đặt $VG_OOB_WRITE_KEY thì callback phải là /<tag>/<token> với tag = HMAC theo token (khoá không nằm trong URL); không đặt → chỉ dựa token (cũ). Một hit chứng minh có request mang token 96-bit tới collector (peer được ghi lại). Cùng giao thức với scanner/pentest/oob.py (LocalCollector/RemoteCollector)."""
import hashlib
import hmac
import json
import os
import re
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

TOKEN = re.compile(r"[0-9a-f]{16,64}")
# Cùng giới hạn với scanner/pentest/oob.py (tests/test_lab_oob_collector.py kiểm parity).
_MAX_TOKENS = 5000
_MAX_HITS_PER_TOKEN = 50
_HIT_TTL_S = 3600
ADMIN_KEY = os.environ.get("VG_OOB_ADMIN_KEY", "")
WRITE_KEY = os.environ.get("VG_OOB_WRITE_KEY", "")   # F6: nếu set, callback phải là /<write_tag(token)>/<token>


def write_tag(token):   # cùng công thức scanner/pentest/oob.py:write_tag (image lab chỉ có stdlib)
    return "vgw1-" + hmac.new(WRITE_KEY.encode(), token.encode(), hashlib.sha256).hexdigest()[:32]


class _Store:
    """Bản sao scanner/pentest/oob.py:_Store (image lab chỉ có stdlib): token → hit, sắp theo lần ghi cuối.
    Đầy thì bỏ token lâu nhất không được ghi; `evicted` đếm số token bị bỏ vì đầy (hết TTL không tính)."""

    def __init__(self, clock=time.monotonic):
        self._lock = threading.Lock()
        self._clock = clock
        self._hits = OrderedDict()    # token → (lần ghi cuối, hits)
        self.evicted = 0

    def _expire(self, now):      # gọi khi đang giữ lock
        while self._hits:
            token, (last, _) = next(iter(self._hits.items()))
            if now - last < _HIT_TTL_S:
                return
            del self._hits[token]

    def add(self, token, peer, method, host, ua):
        with self._lock:
            now = self._clock()
            self._expire(now)
            entry = self._hits.get(token)
            if entry is None:
                while len(self._hits) >= _MAX_TOKENS:
                    self._hits.popitem(last=False)
                    self.evicted += 1
                lst = []
            else:
                lst = entry[1]
            if len(lst) < _MAX_HITS_PER_TOKEN:
                lst.append({"ts": time.time(), "peer": peer, "method": method, "host": host, "ua": ua[:200]})
            self._hits[token] = (now, lst)
            self._hits.move_to_end(token)

    def get(self, token):      # đọc không làm mới thứ tự LRU
        with self._lock:
            self._expire(self._clock())
            entry = self._hits.get(token)
            return list(entry[1]) if entry else []


HITS = _Store()


def _authorized(header):
    if not ADMIN_KEY:
        return False
    got = (header or "")
    return got.startswith("Bearer ") and hmac.compare_digest(got[7:].encode(), ADMIN_KEY.encode())


class H(BaseHTTPRequestHandler):
    server_version, sys_version = "oob", ""

    def log_message(self, *a):
        pass

    def _h(self):
        path = urlsplit(self.path).path
        if path.startswith("/__hits"):           # không bao giờ ghi như hit; sai/thiếu key → 404 như path không tồn tại
            if not (path.startswith("/__hits/") and _authorized(self.headers.get("Authorization"))):
                body = b""
                self.send_response(404)
            else:
                t = path[len("/__hits/"):]
                body = json.dumps(HITS.get(t) if TOKEN.fullmatch(t) else []).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
        else:
            # F6: nếu có WRITE_KEY thì path phải là `/<write_tag(token)>/<token>`; host lab chỉ biết token không giả được hit.
            segs = [s for s in path.strip("/").split("/") if s]
            t = None
            if WRITE_KEY:
                if len(segs) >= 2 and TOKEN.fullmatch(segs[1]) and hmac.compare_digest(segs[0].encode(), write_tag(segs[1]).encode()):
                    t = segs[1]
            elif segs and TOKEN.fullmatch(segs[0]):
                t = segs[0]
            if t:   # chỉ sau khi qua kiểm tag: request sai/thiếu tag không ghi và không đẩy token nào ra
                HITS.add(t, self.client_address[0], self.command, self.headers.get("Host", ""),
                         self.headers.get("User-Agent", ""))
            body = b""
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_OPTIONS = _h


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8081), H).serve_forever()
