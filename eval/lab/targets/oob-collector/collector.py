"""oob-collector (P2-11): collector OOB CỤC BỘ của lab — ghi nhận callback của target cho validator SSRF.

KHÔNG phải dịch vụ công khai: chỉ nằm trên lab_net (internal). Mọi path /<token> (hex 16–64) → ghi hit, trả 200 rỗng.
API đọc hit qua GET /__hits/<token> (JSON) — CHỈ khi gửi `Authorization: Bearer $VG_OOB_ADMIN_KEY`, nếu không 404 (key rỗng → luôn 404, fail-closed).
Ghi hit (F6): ngoài token, nếu đặt $VG_OOB_WRITE_KEY thì callback phải là /<write_key>/<token> (secret nằm trong path để target/SSRF mù tự mang theo); không đặt → chỉ dựa token (cũ). Một hit chứng minh có request mang token 96-bit tới collector (peer được ghi lại). Cùng giao thức với scanner/pentest/oob.py (LocalCollector/RemoteCollector)."""
import hmac
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

TOKEN = re.compile(r"[0-9a-f]{16,64}")
HITS, LOCK = {}, threading.Lock()
ADMIN_KEY = os.environ.get("VG_OOB_ADMIN_KEY", "")
WRITE_KEY = os.environ.get("VG_OOB_WRITE_KEY", "")   # F6: nếu set, callback phải là /<write_key>/<token>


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
                with LOCK:
                    body = json.dumps(HITS.get(t, []) if TOKEN.fullmatch(t) else []).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
        else:
            # F6: ngoài token, nếu có WRITE_KEY thì nó phải là segment đầu (`/<write_key>/<token>`). Secret nằm
            # trong path nên target (kể cả SSRF mù) tự mang theo; host lab chỉ biết token không giả được hit.
            segs = [s for s in path.strip("/").split("/") if s]
            t = None
            if WRITE_KEY:
                if len(segs) >= 2 and hmac.compare_digest(segs[0].encode(), WRITE_KEY.encode()) and TOKEN.fullmatch(segs[1]):
                    t = segs[1]
            elif segs and TOKEN.fullmatch(segs[0]):
                t = segs[0]
            if t:
                with LOCK:
                    lst = HITS.setdefault(t, []) if len(HITS) < 5000 else []
                    if len(lst) < 50:
                        lst.append({"ts": time.time(), "peer": self.client_address[0], "method": self.command,
                                    "host": self.headers.get("Host", ""), "ua": (self.headers.get("User-Agent") or "")[:200]})
            body = b""
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_OPTIONS = _h


ThreadingHTTPServer(("0.0.0.0", 8081), H).serve_forever()
