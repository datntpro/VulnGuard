"""Chạy TRONG vg-under-test: collector OOB thật của lab chỉ ghi hit khi callback mang write tag đúng (#156).

Fail (exit 1) nếu thiếu cấu hình khoá, nếu callback thiếu/sai tag vẫn được ghi, hoặc nếu callback đúng không được ghi."""
import asyncio
import os
import sys
import urllib.error
import urllib.request

from scanner.pentest import oob

BASE = "http://172.31.250.30:8081"   # IP cố định của oob-collector trong docker-compose.lab.yml


def _get(url: str) -> int:
    """Trả mã HTTP. 403 (collector không có write key từ chối mọi callback) không phải ngoại lệ; lỗi khác vẫn raise."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as r:  # nosec B310 - fixed lab-internal http URL
            r.read()
            return r.status
    except urllib.error.HTTPError as e:
        if e.code != 403:
            raise
        return 403


async def check(base: str, admin_key: str, write_key: str) -> list:
    """Trả danh sách lỗi (rỗng = đạt)."""
    if not admin_key or not write_key:
        return ["PENTEST_OOB_ADMIN_KEY / PENTEST_OOB_WRITE_KEY chưa được cấu hình"]
    col = oob.RemoteCollector(base, admin_key=admin_key, write_key=write_key)
    errors = []
    cases = {
        "no tag": lambda t: f"{col.base}/{t}",
        "wrong key": lambda t: f"{col.base}/{oob.write_tag(write_key + 'x', t)}/{t}",
        "tag of another token": lambda t: f"{col.base}/{oob.write_tag(write_key, oob.new_token())}/{t}",
        "raw key as segment": lambda t: f"{col.base}/{write_key}/{t}",
    }
    for name, url_of in cases.items():
        token = oob.new_token()
        _get(url_of(token))      # 403 = bị từ chối = không ghi: đúng ý
        if await col.hits(token):
            errors.append(f"hit recorded for rejected case: {name}")
    token = oob.new_token()
    refused = _get(col.callback_url(token)) == 403
    if refused or len(await col.hits(token)) != 1:
        errors.append("valid callback was not recorded (collector and API keys differ?)")
    code, _ = await col.self_check()
    if code != "ok":
        errors.append(f"collector self-check: {code}")
    return errors


def main() -> int:
    errors = asyncio.run(check(BASE, os.environ.get("PENTEST_OOB_ADMIN_KEY", ""), os.environ.get("PENTEST_OOB_WRITE_KEY", "")))
    for e in errors:
        print(f"FAIL: {e}")
    if not errors:
        print("OK: oob collector enforces the write tag")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
