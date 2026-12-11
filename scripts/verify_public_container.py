"""Check the static release server, without an operational API."""
import gzip
import re
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE = "http://127.0.0.1:4180"


def main():
    deadline = time.monotonic()+30
    while True:
        try:
            with urlopen(BASE, timeout=2) as response:
                html = response.read().decode("utf-8")
                headers = response.headers
            break
        except OSError:
            if time.monotonic()>=deadline:
                raise
            time.sleep(.5)
    assert "HONEYNET" in html
    assert "script-src 'self';" in headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"]=="nosniff"
    assert headers["Cache-Control"]=="no-cache"
    assert not headers.get("Set-Cookie")
    match = re.search(r'src="(/assets/[^"]+\.js)"',html)
    assert match, "Missing compiled public entry"
    with urlopen(Request(BASE+match.group(1),headers={"Accept-Encoding":"gzip"}),timeout=5) as response:
        assert "immutable" in response.headers["Cache-Control"]
        assert response.headers["Content-Encoding"]=="gzip"
        assert gzip.decompress(response.read())
    for path in ("/workspace.html","/api/health","/demo-api/health","/.env","/data/honeypot.db","/logs/cowrie.json","/missing.mp4"):
        try:
            urlopen(BASE+path,timeout=5).close()
            raise AssertionError("Unexpected public route: "+path)
        except HTTPError as exc:
            assert exc.code==404,(path,exc.code)
            assert exc.headers.get("X-Content-Type-Options")=="nosniff"
    print("Public static container: CSP, cache, gzip, no operational routes — passed.")


if __name__=="__main__":
    main()
