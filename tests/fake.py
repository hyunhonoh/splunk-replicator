"""Splunk 없이 프로그램 전체 흐름을 확인한다(윈도우·리눅스 빌드용).
복제기가 쓰는 검색만 흉내 낸 A·B를 띄운다. Splunk와 맞는지는 e2e.py와 cluster/가 확인한다."""
import collections
import http.server
import json
import re
import threading
import time
import urllib.parse

from client import App
from splunk import SplunkError

E0, N, LATE = 1794236400, 6000, 1000
E1 = E0 + 2 * N  # 색인 시각
DATA = {"src": [], "dst": [], "t": []}  # 인덱스 → 이벤트
for i in range(N):
    # 뒤 1000건은 _time이 여러 해 전인데 나중에(색인 시각 E1) 들어온 것
    DATA["src"].append({"_time": E0 + i * 2 if i < N - LATE else E0 - (i - N + LATE) * 86400 * 2, "_indextime": E1 + (i >= N - LATE) * 100, "_raw": '가나다 "%d" \\ 끝' % i, "_bkt": "src~1~G", "_cd": "1:%d" % i, "host": "h", "source": "s",
                        "sourcetype": "t%d" % (i % 2), "fields": {"date_hour": str(i % 24), "tags": ["x", "y"]}})
LOCK = threading.Lock()
CUT = [0]  # n번째 본 전송은 저장만 하고 응답을 끊는다


def search(spl, form):
    if "makeresults" in spl:
        return [{"ok": "1"}]
    name = re.search(r'index="?([\w*]+)', spl)
    name = name and name[1]
    if "eventcount" in spl:
        return [{"index": k, "server": "idx1", "count": str(len(v))} for k, v in DATA.items() if name in (k, "*")]
    if "walklex" in spl:
        return [{"field": f} for f in ("date_hour", "tags", "host")]
    if "dbinspect" in spl or "| rest" in spl:
        return []
    with LOCK:
        ev = list(DATA[name])
    e, l = (re.search(k + r"=(\d+)", spl) for k in (" earliest", " latest"))
    ev = [x for x in ev if (not e or x["_time"] >= int(e[1])) and (not l or x["_time"] < int(l[1]))]
    e, l = (re.search(k + r"=(\d+)", spl) for k in ("_index_earliest", "_index_latest"))
    ev = [x for x in ev if (not e or x["_indextime"] >= int(e[1])) and (not l or x["_indextime"] < int(l[1]))]
    sts = re.findall(r'[( ]sourcetype="([^"]+)"', spl)
    ev = [x for x in ev if not sts or x["sourcetype"] in sts]
    for k, v in re.findall(r'(rep_src|rep_job)(?:=|::)"?([\w-]+)', spl):
        ev = [x for x in ev if x["fields"].get(k) == v]
    if "tstats" in spl:
        names = re.findall(r'count\("([^"]+)"\) as c\d+', spl)
        if names:
            return [{"c%d" % i: str(sum(1 for x in ev if n in x or n in x["fields"])) for i, n in enumerate(names)}]
        span = re.search(r"span=(\d+)s", spl)
        by = "rep_id" if "by rep_id" in spl else "sourcetype" if "by sourcetype" in spl else None
        if "min(_time)" in spl and not by:
            return [{"count": str(len(ev)), **({"first": str(min(x["_time"] for x in ev)), "last": str(max(x["_time"] for x in ev))} if ev else {})}]
        if not span and not by:
            return [{"count": str(len(ev))}]
        g = {}
        for x in ev:
            k = x["_time"] // int(span[1]) * int(span[1]) if span else x["fields"].get(by) or x[by]
            g.setdefault(k, []).append(x["_time"])
        if "stats count as u" in spl:
            return [{"u": str(len(g)), "c": str(len(ev))}]
        return [{"t" if span else by: str(k), "count": str(len(v)), "first": str(min(v)), "last": str(max(v))} for k, v in sorted(g.items())]
    head = re.search(r"head (\d+)", spl)
    ev = ev[:int(head[1])] if head else ev
    return [{**{k: v for k, v in x.items() if k != "fields"}, **x["fields"], "_time": "x", "_sourcetype": x["sourcetype"], "rep_t": "%d.000" % x["_time"]} for x in ev]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, d, status=200):
        self.send_response(status)
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        self.wfile.write(d)

    def do_GET(self):
        self.reply(json.dumps({"entry": [{"content": {"serverName": "fake", "version": "0"}}]}).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path.endswith("/event"):
            if not body:
                return self.reply(b'{"text":"No data","code":5}', 400)
            for line in body.split("\n"):
                x = json.loads(line)
                f = x["fields"]
                with LOCK:
                    DATA[x["index"]].append({"_time": int(float(x["time"])), "_indextime": int(time.time()), "_raw": x["event"], "host": x["host"], "source": x["source"],
                                             "_bkt": "b", "_cd": "0", "sourcetype": f.pop("rep_st", x["sourcetype"]), "fields": f})
            if CUT[0] and len(body) > 10000:
                CUT[0] -= 1
                if not CUT[0]:
                    self.close_connection = True
                    return self.connection.close()
            return self.reply(b'{"text":"Success","code":0}')
        f = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}
        # 청크로 나눠 보내 응답을 읽는 부분도 확인한다
        self.send_response(200)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        d = "".join(json.dumps({"result": r}) + "\n" for r in search(f["search"], f)).encode()
        for i in range(0, len(d), 5000):
            c = d[i:i + 5000]
            self.wfile.write(b"%x\r\n%s\r\n" % (len(c), c))
        self.wfile.write(b"0\r\n\r\n")

    def log_message(self, *a):
        pass


s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=s.serve_forever, daemon=True).start()
url = "http://127.0.0.1:%d" % s.server_port
conn = {"a": {"url": url, "verify": True}, "b": {"url": url, "verify": True, "hec_url": url, "hec_token": "x"}}

a = App()
# 운영체제의 인증서 목록으로 https 접속이 되는지: 인증서 오류가 아니라 HTTP 오류여야 한다
r = a.connect({**conn, "a": {"url": "https://github.com", "verify": True}})
assert "HTTP 4" in r["a"]["error"], r
r = a.connect(conn)
assert all(v["ok"] for v in r.values()), r
r = a.scan({"index": "src", "dest": "dst", "e": E0 - LATE * 86400 * 2, "l": E0 + N * 2})
assert [(x["sourcetype"], x["count"], x["fields"]) for x in r["sourcetypes"]] == [
    (t, N // 2, {"date_hour": N // 2, "tags": N // 2}) for t in ("t0", "t1")], r
d = {"scan": r["scan"], "sourcetypes": ["t0", "t1"], "test": "t", "options": {"settle": 2, "mb_per_sec": 0.05, "max_events": 1000}}
try:
    a.create(d)
    raise SystemExit("시험 전송 없이 작업이 만들어짐")
except SplunkError as e:
    assert "미리보기" in str(e), e
p = a.preview(d)
assert all(x["same"] == x["sent"] == 5 for x in p["results"]), p
jid = a.create(d)["id"]
a.start({"id": jid})
time.sleep(1.5)
a.crash()
a = App(a.folder)
j = a.job({"id": jid})
print("강제 종료 뒤:", j["status"], j["note"], collections.Counter(x["state"] for x in j["slices"]))
assert j["status"] == "paused" and len(DATA["dst"]) < N, len(DATA["dst"])
a.connect(conn)
a.start({"id": jid})
t = time.time()
while a.running() and time.time() - t < 90:
    time.sleep(0.3)
j = a.job({"id": jid})
print("이어하기:", j["status"], j["note"], "B", len(DATA["dst"]), "건")
assert j["status"] == "done", j
strip = lambda i: sorted((x["_time"], x["_raw"], x["sourcetype"], json.dumps({k: v for k, v in x["fields"].items() if k[:4] != "rep_"})) for x in DATA[i])
assert strip("src") == strip("dst")
assert all(x["a"] == x["b"] for x in a.fields({"id": jid})["rows"])

# 색인 시각 기준: 나중에 들어온 것만, _time은 언제든. 먼저 앞의 것을 옮겨 두고 같은 B 인덱스에 이어서 옮긴다
DATA["dst"].clear()
opt = {"settle": 2, "verify_timeout": 10, "max_events": 1000}
for e, l, want in ((E1, E1 + 100, N - LATE), (E1 + 100, E1 + 101, LATE), (E1, E1 + 101, 0)):
    r = a.scan({"index": "src", "dest": "dst", "e": e, "l": l, "by": "index"})
    count = sum(x["count"] for x in r["sourcetypes"])
    d = {"scan": r["scan"], "sourcetypes": ["t0", "t1"], "test": "t", "options": opt, "accept_existing": True}
    assert len(a.peek(d)["timeline"]) <= 81
    a.preview(d)
    jid = a.create(d)["id"]
    for call in ("start", "recheck"):
        a.again(call, {"id": jid})
        t = time.time()
        while a.running() and time.time() - t < 60:
            time.sleep(0.2)
        j = a.job({"id": jid})
        print("색인 시각:", count, call, j["status"], j["note"], "구간", len(j["slices"]), "B", len(DATA["dst"]))
        assert j["status"] == "done" and sum(x["sent"] for x in j["slices"]) == want, j
        assert sum(x["found"] for x in j["slices"]) == count
    if want:
        assert all(x["a"] == x["b"] for x in a.fields({"id": jid})["rows"])
assert strip("src") == strip("dst")
assert a.scan({"index": "src", "dest": "dst", "e": E1 + 200, "l": E1 + 300, "by": "index"})["sourcetypes"] == []
# 이 작업이 보낸 것이 사라지면 같은 시각대에 다른 작업의 이벤트가 있어도 알아챈다
j = next(x for x in a.state()["jobs"] if x["expected"] == LATE)
gone = [x for x in DATA["dst"] if x["fields"]["rep_job"] == j["id"]][0]
DATA["dst"].remove(gone)
DATA["dst"].append({**gone, "_raw": "다른 것", "fields": {**gone["fields"], "rep_id": "other", "rep_job": "other"}})
a.again("recheck", {"id": j["id"]})
t = time.time()
while a.running() and time.time() - t < 60:
    time.sleep(0.2)
bad = [x["note"] for x in a.job({"id": j["id"]})["slices"] if x["state"] != "done"]
print("사라진 이벤트:", bad)
assert bad == ["B에서 1건이 보이지 않음"]


# 이미 옮긴 것이 섞인 구간을 멈췄다 이어하거나, 응답이 끊겨 이어 보낸 뒤에도 이 작업의 몫을 바로 센다
def wait(jid):
    time.sleep(0.3)
    t = time.time()
    while a.running() and time.time() - t < 60:
        time.sleep(0.2)
    j = a.job({"id": jid})
    print("  ", j["status"], j["note"], [(x["state"], x["note"], x["sent"], x["skipped"], x["found"]) for x in j["slices"]])
    return j


def make(e, l, by, cut=0, **more):
    r = a.scan({"index": "src", "dest": "dst", "e": e, "l": l, "by": by})
    d = {"scan": r["scan"], "sourcetypes": ["t0"], "test": "t", "options": {"settle": 2, "verify_timeout": 5, "max_events": 10000, **more}, "accept_existing": True}
    a.preview(d)
    jid = a.create(d)["id"]
    CUT[0] = cut
    a.start({"id": jid})
    return jid


def fill(late):
    DATA["dst"].clear()
    DATA["src"][:] = [{"_time": E0 + i // 2, "_indextime": E1 + 100 * late(i), "_raw": "%d " % i + "y" * 50, "_bkt": "b", "_cd": "1:%d" % i, "host": "h",
                       "source": "s", "sourcetype": "t0", "fields": {}} for i in range(6000)]


fill(lambda i: 0)
print("멈췄다 이어하기:")
assert wait(make(E0, E0 + 1500, "time"))["status"] == "done"
jid = make(E0, E0 + 3000, "time", mb_per_sec=0.03)
t = time.time()
while a.job({"id": jid})["slices"][0]["acked"] < 4000 and time.time() - t < 30:
    time.sleep(0.05)
a.pause({"id": jid})
j = wait(jid)
assert j["status"] == "paused" and j["slices"][0]["state"] == "sending", j
a.start({"id": jid})
j = wait(jid)
assert j["status"] == "done" and [(x["sent"], x["skipped"]) for x in j["slices"]] == [(3000, 3000)] and len(DATA["dst"]) == 6000, j

fill(lambda i: i % 2)
print("응답이 끊긴 뒤 사라진 이벤트:")
assert wait(make(E1, E1 + 100, "index"))["status"] == "done"
jid = make(E1 + 100, E1 + 200, "index", cut=2)
j = wait(jid)
assert CUT == [0] and j["status"] == "done" and [(x["sent"], x["skipped"]) for x in j["slices"]] == [(3000, 0)] and len(DATA["dst"]) == 6000, j
gone = [x for x in DATA["dst"] if x["fields"]["rep_job"] == jid][:500]
DATA["dst"][:] = [x for x in DATA["dst"] if not any(x is y for y in gone)]
a.again("recheck", {"id": jid})
j = wait(jid)
assert [(x["state"], x["found"]) for x in j["slices"]] == [("mismatch", 2500)], j
print("통과")
