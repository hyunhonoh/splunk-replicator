"""시험이 A·B를 직접 검색해 결과를 확인할 때 쓴다."""
import base64
import http.client
import json
import re
import ssl
import urllib.parse


class SplunkError(Exception):
    pass


PARTIAL = re.compile(r"incomplete|partial|peer|unable to distribute", re.I)


def _connect(url, verify, timeout):
    u = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise SplunkError("주소가 올바르지 않습니다: %s" % url)
    if u.scheme == "http":
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)


class Splunk:
    """관리 포트(8089)로 검색한다."""

    def __init__(self, url, user="", password="", token="", verify=True):
        self.url, self.verify = url.strip().rstrip("/"), verify
        if token:
            self.auth = {"Authorization": "Bearer " + token}
        elif user:
            raw = ("%s:%s" % (user, password)).encode()
            self.auth = {"Authorization": "Basic " + base64.b64encode(raw).decode()}
        else:
            self.auth = {}

    def search(self, spl, earliest=None, latest=None, timeout=600):
        """결과를 한 줄씩 낸다. 검색이 오류나 부분 결과를 알리면 예외를 던진다."""
        form = {"search": spl, "output_mode": "json", "preview": "0",
                "adhoc_search_level": "fast",
                "earliest_time": earliest if earliest is not None else "0"}
        if latest is not None:
            form["latest_time"] = latest
        conn = _connect(self.url, self.verify, timeout)
        try:
            conn.request("POST", "/servicesNS/nobody/search/search/jobs/export",
                         urllib.parse.urlencode(form),
                         {**self.auth, "Content-Type": "application/x-www-form-urlencoded"})
            res = conn.getresponse()
            if res.status == 401:
                raise SplunkError("로그인 실패(401): 계정이나 토큰을 확인하세요")
            if res.status != 200:
                raise SplunkError("검색 실패(HTTP %s): %s" % (res.status, res.read(400).decode("utf-8", "replace")))
            for line in res:
                if not line.strip():
                    continue
                row = json.loads(line)
                for m in row.get("messages") or []:
                    # 일부 인덱서가 빠진 결과로 복제하면 누락을 알 수 없으므로 경고도 막는다
                    if m.get("type") in ("FATAL", "ERROR") or (m.get("type") == "WARN" and PARTIAL.search(m.get("text") or "")):
                        text = m.get("text") or ""
                        if PARTIAL.search(text):
                            raise SplunkError("인덱서 일부가 응답하지 않아 결과가 불완전합니다. 복구된 뒤 다시 하세요 (%s)" % text[:160])
                        raise SplunkError("검색 오류: %s" % text)
                if row.get("result"):
                    yield row["result"]
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise SplunkError("검색 연결 실패: %s: %s" % (type(e).__name__, e)) from e
        finally:
            conn.close()

    def rows(self, spl, **kw):
        return list(self.search(spl, **kw))
