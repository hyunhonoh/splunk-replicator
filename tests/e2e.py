"""실제 Splunk 한 대로 하는 통합 시험(README '시험' 참고).
python3 tests/e2e.py <단계> <관리주소> <HEC주소> <HEC토큰>
"""
import http.client
import http.server
import json
import sys
import threading
import time
import urllib.parse

from client import App
from splunk import SplunkError

STEP, MGMT, HEC, TOKEN = sys.argv[1:5]
E0, L0 = 1790000000, 1799999999


def app(hec=HEC, folder=None):
    a = App(folder)
    side = {"url": MGMT, "verify": False}
    r = a.connect({"a": side, "b": {**side, "hec_url": hec, "hec_token": TOKEN}})
    assert all(v["ok"] for v in r.values()), r
    return a


def make(a, index, dest, sts=None, e=E0, l=L0, by="time", **opt):
    r = a.scan({"index": index, "dest": dest, "e": e, "l": l, "by": by})
    opt = {"settle": 4, "verify_timeout": 60, **opt}
    d = {"scan": r["scan"], "sourcetypes": sts or [s["sourcetype"] for s in r["sourcetypes"]], "options": opt,
         "test": "m_test", "accept_existing": True, "accept_diff": True}
    p = a.preview(d)
    return r, p, a.create(d)["id"]


def run(a, jid, call="start", limit=90):
    getattr(a, call)({"id": jid})
    return wait(a, jid, limit)


def wait(a, jid, limit=90):
    t = time.time()
    while a.running() and time.time() - t < limit:
        time.sleep(0.3)
    j = a.job({"id": jid})
    s = j["slices"]
    print("  ", j["status"], j["note"], {k: sum(x[k] or 0 for x in s) for k in ("expected", "total", "sent", "skipped", "found", "dup")},
          "구간", len(s), {x["note"] for x in s if x["note"]}, "%.1f초" % (time.time() - t))
    return j


class Flaky(http.server.BaseHTTPRequestHandler):
    """HEC 앞의 불안정한 중계기: 정해진 순번의 요청에서 응답을 돌려주지 않는다."""
    protocol_version, n, drop, lose = "HTTP/1.1", 0, (), ()

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Flaky.n += 1
        k, u = Flaky.n, urllib.parse.urlsplit(HEC)
        if k not in Flaky.lose:  # lose: B에 닿지도 않음 / drop: B는 받았지만 응답이 사라짐
            c = http.client.HTTPConnection(u.hostname, u.port)
            c.request("POST", self.path, body, {k: v for k, v in self.headers.items() if k != "Host"})
            r = c.getresponse()
            data = r.read()
        if k in Flaky.drop or k in Flaky.lose:
            self.close_connection = True
            return self.connection.close()
        self.send_response(r.status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def flaky(drop, lose):
    Flaky.drop, Flaky.lose = drop, lose
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Flaky)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d" % s.server_port


if STEP == "types":  # stash·csv·json·여러 줄·변환 있는 sourcetype
    a = app()
    for index in ("src", "src2", "m_src"):
        r, p, jid = make(a, index, "m_dst")
        print(index, r["warnings"], [(s["sourcetype"], s["count"], len(s["fields"]), s["doubled"]) for s in r["sourcetypes"]])
        for o in p["results"]:
            print("   미리보기", o)
        assert run(a, jid)["status"] == "done"
        bad = [x for x in a.fields({"id": jid})["rows"] if x["a"] != x["b"]]
        print("   필드 비교 불일치:", bad)
elif STEP == "again":  # 같은 기간을 다시 돌리면 모두 건너뛴다
    a = app()
    _, _, jid = make(a, "src", "m_dst")
    j = run(a, jid)
    assert j["status"] == "done" and sum(x["sent"] for x in j["slices"]) == 0
elif STEP in ("flaky", "flaky-notrack"):
    track = STEP == "flaky"
    dest = "m_dst2" if track else "m_dst3"
    # 1=연결 확인, 2=미리보기, 그 뒤가 본 전송
    a = app(flaky((5, 12), (8, 17)))
    _, _, jid = make(a, "d_raw", dest, ["t_log"], track=track, max_events=20000, workers=2)
    j = run(a, jid)
    if track:
        assert j["status"] == "done", j["status"]
        assert run(a, jid, "recheck")["status"] == "done"
    print("   B 실제:", a.b.rows("search index=%s | stats count dc(_raw) as uniq" % dest))
elif STEP == "kill":  # 실행 중 강제 종료 → 다시 띄워 이어하기
    a = app()
    _, _, jid = make(a, "d_raw", "d_event", ["t_log"], max_events=20000, mb_per_sec=6)
    a.start({"id": jid})
    time.sleep(4)
    a.crash()
    a = app(folder=a.folder)
    j = a.state()["jobs"][0]
    print("   종료 직후:", j["status"], j["note"], j["handled"])
    assert j["status"] == "paused" and 0 < j["handled"] < j["expected"]
    assert run(a, jid)["status"] == "done"
    print("   B 실제:", a.b.rows("search index=d_event host=bulk | stats count dc(_raw) as uniq"))
elif STEP == "web":  # 다른 사이트나 토큰 없는 요청은 거절한다
    a = app()
    assert a.http("POST", "/api/state", "{}")[0] == 403
    assert a.http("POST", "/api/state", "{}", X_Token="x" * 48)[0] == 403
    assert a.http("GET", "/", Host="evil.example")[0] == 403
    assert a.http("POST", "/api/state", "{}", X_Token=a.token, Host="evil.example")[0] == 403
    assert a.http("POST", "/api/nope", "{}", X_Token=a.token)[0] == 404
    assert a.http("POST", "/api/scan", "{bad", X_Token=a.token)[0] == 400
    assert a.http("POST", "/api/scan", "{}", X_Token=a.token)[0] == 400
    assert a.http("GET", "/../Cargo.toml")[0] == 404
    for bad in ("x | delete", 'x" OR index="*', "", "*"):
        try:
            a.scan({"index": bad, "dest": "m_dst", "e": E0, "l": L0})
            raise SystemExit("막지 못함: " + bad)
        except SplunkError as e:
            assert "인덱스 이름" in str(e), e
elif STEP == "options":  # date_* 만들기, 수신 앱을 끄면 차이가 보이는지
    a = app()
    r = a.scan({"index": "src2", "dest": "m_dst", "e": E0, "l": L0})
    p = a.preview({"scan": r["scan"], "sourcetypes": ["sumhec"], "options": {"fill_date": True}, "test": "m_test"})
    print("  ", p["results"])
    assert p["results"][0]["diffs"]["date_year"] == [None, "2026"]
    r = a.scan({"index": "src", "dest": "m_dst", "e": E0, "l": L0})
    p = a.preview({"scan": r["scan"], "sourcetypes": ["t_sed"], "options": {"receiver": False}, "test": "m_test"})
    print("  ", p["results"])
    assert "_raw" in p["results"][0]["diffs"]
elif STEP == "indextime":  # 색인 시각 기준: _time이 여러 해 전이나 미래여도 그 기간에 들어온 것만 옮긴다
    # m_src에 두 번 나눠 넣는다. HEC 토큰이 m_src를 허용해야 한다
    tag, now = "it%d" % time.time(), int(time.time())

    def put(name, days):
        body = "\n".join(json.dumps({"time": now - d * 86400 / 10, "index": "m_src", "sourcetype": "t_it", "host": "h", "source": tag,
                                     "event": "%s %s %d" % (tag, name, i)}) for i, d in enumerate(days))
        u = urllib.parse.urlsplit(HEC)
        c = http.client.HTTPConnection(u.hostname, u.port)
        c.request("POST", "/services/collector/event", body, {"Authorization": "Splunk " + TOKEN})
        assert c.getresponse().status == 200
        for _ in range(40):
            r = a.a.rows('| tstats count min(_indextime) as x max(_indextime) as y where index=m_src source=%s' % tag)
            if r and int(r[0]["count"]) >= want[name]:
                return int(r[0]["y"]) + 1
            time.sleep(1)
        raise SystemExit("색인되지 않음")

    a, want = app(), {"old": 300, "new": 638}
    t0 = int(time.time())
    t1 = put("old", range(300))
    time.sleep(2)
    t2 = put("new", [*range(300), *range(-20, 0), *range(3000, 30000, 1500)])
    for e, l, n in ((t0, t1, 300), (t1, t2, 338), (t0, t2, 0)):  # 마지막은 모두 건너뛴다
        r, p, jid = make(a, "m_src", "m_dst", ["t_it"], e, l, "index")
        assert all(o["same"] == o["sent"] > 0 for o in p["results"]), p
        k = a.peek({"scan": r["scan"], "sourcetypes": ["t_it"], "options": {}})
        assert sum(c for _, c in k["timeline"]) == (n or 638) and all((t - k["timeline"][0][0]) % k["span"] == 0 for t, _ in k["timeline"]), (k["span"], k["timeline"])
        j = run(a, jid)
        assert j["status"] == "done" and sum(x["sent"] for x in j["slices"]) == n
        assert run(a, jid, "recheck")["status"] == "done"
        if n:
            assert all(x["a"] == x["b"] for x in a.fields({"id": jid})["rows"])
    k = "search index=%s source=" + tag + " latest=+10d | eval k=md5(_raw._time.host.sourcetype) | stats count dc(k) as uniq sum(eval(tonumber(substr(k,1,8),16))) as chk"
    x, y = a.a.rows(k % "m_src"), a.b.rows(k % "m_dst")
    print("   내용 대조", x == y, x, y)
    assert x == y and x[0]["count"] == x[0]["uniq"] == "638"
elif STEP == "no-receiver":  # 수신 앱이 없으면 작업을 만들 수 없어야 한다
    a = app()
    try:
        make(a, "src", "m_dst")
        raise SystemExit("막지 못함")
    except SplunkError as e:
        print("  ", e)
        assert "미리보기" in str(e)
print("통과", STEP)
