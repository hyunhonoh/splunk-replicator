"""Splunk 접속: 관리 포트 검색(export)과 HEC 전송. 표준 라이브러리만 쓴다."""
import base64
import http.client
import json
import re
import ssl
import time
import urllib.parse
import uuid


class SplunkError(Exception):
    """원인이 분명한 실패(서버가 거절했거나 아직 보내지 않음)."""


class Uncertain(Exception):
    """보냈는데 B가 받았는지 알 수 없는 실패(응답 전에 끊김 등)."""


def q(value):
    """SPL 큰따옴표 문자열로 감싼다."""
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


PARTIAL = re.compile(r"incomplete|partial|peer|unable to distribute", re.I)
INDEX_RE = re.compile(r"^[a-z0-9_][a-z0-9_-]{0,79}$")


def check_index(name):
    if not INDEX_RE.match(name or ""):
        raise SplunkError("인덱스 이름이 올바르지 않습니다: %r" % name)
    return name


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

    def info(self):
        """로그인을 확인하고 서버 이름과 버전을 돌려준다. 일반 계정은 정보가 없을 수 있다."""
        if not self.rows("| makeresults | eval ok=1"):
            raise SplunkError("검색 결과가 비어 있습니다. 계정의 검색 권한을 확인하세요")
        conn = _connect(self.url, self.verify, 30)
        try:
            conn.request("GET", "/services/server/info?output_mode=json", headers=self.auth)
            c = json.loads(conn.getresponse().read())["entry"][0]["content"]
            return {"serverName": c.get("serverName") or self.url, "version": c.get("version") or "?"}
        except (OSError, http.client.HTTPException, ValueError, KeyError, IndexError):
            return {"serverName": self.url, "version": "?"}
        finally:
            conn.close()


class Hec:
    """B의 HEC(8088). 작업자마다 하나씩 만들어 연결을 유지한다."""

    def __init__(self, url, token, verify=True):
        self.url, self.token, self.verify = url.strip().rstrip("/"), token, verify
        self.channel = str(uuid.uuid4())  # ACK를 켠 토큰은 채널이 필요하다
        self.conn, self.cookie = None, ""

    def close(self):
        if self.conn:
            self.conn.close()
        self.conn = None

    def _call(self, path, body):
        if self.conn is None:
            self.conn = _connect(self.url, self.verify, 60)
            try:
                self.conn.connect()
            except OSError as e:
                self.close()
                raise SplunkError("HEC 연결 실패: %s" % e) from e
        head = {"Authorization": "Splunk " + self.token, "X-Splunk-Request-Channel": self.channel,
                "Content-Type": "application/json"}
        if self.cookie:
            head["Cookie"] = self.cookie
        try:
            self.conn.request("POST", path, body, head)
            res = self.conn.getresponse()
            data = res.read()
        except (OSError, http.client.HTTPException) as e:
            self.close()
            raise Uncertain("HEC 응답을 받지 못함: %s: %s" % (type(e).__name__, e)) from e
        if res.getheader("Set-Cookie"):
            self.cookie = "; ".join(c.split(";")[0] for c in res.headers.get_all("Set-Cookie"))
        try:
            return res.status, json.loads(data)
        except ValueError:
            return res.status, {"text": data[:200].decode("utf-8", "replace")}

    def check(self):
        """이벤트를 넣지 않고 토큰을 확인한다: 빈 요청에 '데이터 없음(5)'이 오면 토큰은 유효하다."""
        status, r = self._call("/services/collector/event", b"")
        self.close()
        if r.get("code") == 5:
            return "HEC 토큰 정상"
        raise SplunkError("HEC 확인 실패(HTTP %s): %s" % (status, r.get("text")))

    def send(self, body, wait=time.sleep):
        """한 묶음을 보낸다. 바쁘다는 거절(429·503)은 기다렸다 다시 보낸다."""
        delay = 1
        for attempt in range(8):
            status, r = self._call("/services/collector/event", body)
            if status == 200:
                # ACK 토큰이어도 기다리지 않는다(클러스터에서는 너무 느리다).
                # 저장 여부는 검증 단계가 B를 검색해 확인한다.
                return
            if status in (429, 503) and "code" in r:  # Splunk가 직접 거절: 저장되지 않음
                wait(delay)
                delay = min(delay * 2, 30)
                continue
            if "code" not in r or "invalid-event-number" in r:
                # 중간 장비의 응답이거나, 묶음 앞부분은 저장됐을 수 있다
                raise Uncertain("HEC 응답 이상(HTTP %s): %s" % (status, r.get("text")))
            raise SplunkError("HEC 거절(HTTP %s, 코드 %s): %s" % (status, r.get("code"), r.get("text")))
        raise SplunkError("B의 HEC가 계속 바쁩니다(HTTP %s)" % status)
