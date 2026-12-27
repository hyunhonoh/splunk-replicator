"""클러스터 2개 시험. up.sh 뒤에 python3 test.py <단계>
prep 준비 확인·계정 만들기 | basic 관리자+HEC 2대 | lb 토큰 로그인+로드밸런서+ACK | min 최소 권한
kill-b 전송 중 B 인덱서 강제 종료 | kill-a 읽는 중 A 인덱서 강제 종료 | rest 나머지만 | indextime 색인 시각 기준 | final 전체 대조
"""
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from client import App, servers
from splunk import Splunk, SplunkError, _connect

ENV = dict(l.strip().split("=", 1) for l in open(os.path.join(HERE, ".env")))
A, B = "https://127.0.0.1:28089", "https://127.0.0.1:28090"
HECS = ["https://127.0.0.1:28188", "https://127.0.0.1:28288"]
DAY = 86400
T0 = 1794236400  # 2026-11-10 00:00 KST
ADMIN = {"user": "admin", "password": ENV["ADMIN_PW"], "verify": False}
TOKENS = os.path.join(HERE, ".tokens")


def docker(*a):
    return subprocess.run(["docker", "--context", os.environ.get("CTX", "colima-splrep"), *a], capture_output=True, text=True)


def rest(url, path, **form):
    s = Splunk(url, "admin", ENV["ADMIN_PW"], verify=False)
    c = _connect(url, False, 60)
    c.request("POST", path + "?output_mode=json", urllib.parse.urlencode(form), s.auth)
    r = c.getresponse()
    return r.status, r.read().decode()


def balancer():
    """연결마다 인덱서를 번갈아 고르는 TCP 로드밸런서."""
    srv, n = socket.create_server(("127.0.0.1", 0)), [0]

    def pipe(x, y):
        try:
            while d := x.recv(65536):
                y.sendall(d)
        except OSError:
            pass
        for s in (x, y):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def loop():
        while True:
            c, _ = srv.accept()
            for _ in HECS:
                n[0] += 1
                u = urllib.parse.urlsplit(HECS[n[0] % 2])
                try:
                    d = socket.create_connection((u.hostname, u.port), 5)
                    break
                except OSError:
                    continue
            threading.Thread(target=pipe, args=(c, d), daemon=True).start()
            threading.Thread(target=pipe, args=(d, c), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return "https://127.0.0.1:%d" % srv.getsockname()[1]


def app(a=ADMIN, b=ADMIN, hec=",".join(HECS), token=ENV["HEC_TOKEN"]):
    x = App()
    r = x.connect({"a": {"url": A, "verify": False, **a}, "b": {"url": B, "verify": False, **b, "hec_url": hec, "hec_token": token}})
    print("  연결", r)
    assert all(v["ok"] for v in r.values())
    return x


def make(x, e, l, by="time", **opt):
    r = x.scan({"index": "rep_main", "dest": "rep_main", "e": e, "l": l, "by": by})
    print("  조사", r["servers"], r["warnings"], r["dest"], [(s["sourcetype"], s["count"], len(s["fields"]), s["doubled"]) for s in r["sourcetypes"]])
    d = {"scan": r["scan"], "sourcetypes": [s["sourcetype"] for s in r["sourcetypes"]], "test": "rep_test",
         "options": {"settle": 10, "verify_timeout": 90, "max_events": 8000, **opt}, "accept_existing": True, "accept_diff": True}
    for o in x.preview(d)["results"]:
        print("  미리보기", o["sourcetype"], o["sent"], o["found"], o["same"], o["diffs"])
    return x.create(d)["id"]


def report(x, jid):
    j = x.job({"id": jid})
    s = j["slices"]
    print("  ", j["status"], j["note"], {k: sum(v[k] or 0 for v in s) for k in ("expected", "sent", "skipped", "found", "dup")},
          "구간", len(s), sorted({v["note"] for v in s if v["note"]})[:4], flush=True)
    return j


def wait(x, jid, limit=80):
    t = time.time()
    while x.running() and time.time() - t < limit:
        time.sleep(0.5)
    print("   %.0f초" % (time.time() - t), end="")
    return report(x, jid)


def fields(x, jid):
    r = x.fields({"id": jid})["rows"]
    print("   필드", len(r), "개 비교, 다름:", [v for v in r if v["a"] != v["b"]])
    assert all(v["a"] == v["b"] for v in r)


step = sys.argv[1]
print("==", step, ENV["SPLUNK_VER"], flush=True)
a, b = (Splunk(u, "admin", ENV["ADMIN_PW"], verify=False) for u in (A, B))
if step == "prep":
    for t in range(18):
        try:
            n = a.rows("| tstats count where index=rep_main by splunk_server")
            hb = [i["index"] for i in b.rows("| eventcount summarize=false index=rep_main")]
            print("  ", n, "B 인덱서", len(hb), flush=True)
            if sum(int(v["count"]) for v in n) >= 144000 and len(hb) == 2:
                break
        except SplunkError as e:
            print("  ", str(e)[:200], flush=True)
        time.sleep(4)
    toks = {}
    for u in (A, B):
        for name, role in (("rep", "replicator"), ("repmin", "min")):
            print("  계정", name, rest(u, "/services/authentication/users", name=name, password=ENV["ADMIN_PW"], roles=role)[0])
        print("  토큰 켜기", rest(u, "/services/admin/token-auth/tokens_auth", disabled="false")[0])
        import json
        s, r = rest(u, "/services/authorization/tokens", name="rep", audience="test")
        toks[u] = json.loads(r)["entry"][0]["content"]["token"] if s in (200, 201) else print(s, r[:300])
    with open(os.open(TOKENS, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(toks, f)
    a.rows("search index=rep_main sourcetype=t_log earliest=%d latest=%d | head 300 | fields _time, id, user | table _time id user | collect index=rep_main" % (T0, T0 + 3600))
elif step == "basic":
    x = app()
    jid = make(x, T0, T0 + DAY)
    x.start({"id": jid})
    assert wait(x, jid)["status"] == "done"
    fields(x, jid)
    print("  B 분포", b.rows("| tstats count where index=rep_main by splunk_server"))
elif step == "lb":
    import json
    t = json.load(open(TOKENS))
    x = app({"token": t[A]}, {"token": t[B]}, balancer(), ENV["ACK_TOKEN"])
    jid = make(x, T0 + 2 * DAY, T0 + 3 * DAY)
    x.start({"id": jid})
    assert wait(x, jid)["status"] == "done"
    fields(x, jid)
elif step == "min":
    low = {"user": "repmin", "password": ENV["ADMIN_PW"]}
    x = app(low, low)
    jid = make(x, T0 + 2 * DAY, T0 + 2 * DAY + 3600)
    x.start({"id": jid})
    assert wait(x, jid)["status"] == "done"
elif step in ("kill-b", "kill-a"):
    e = T0 + DAY + (0 if step == "kill-b" else DAY // 2)
    x = app()
    jid = make(x, e, e + DAY // 2, mb_per_sec=0.4)
    node = "splrep-%s-idx1-1" % step[-1]
    x.start({"id": jid})
    time.sleep(6)
    report(x, jid)
    print("   강제 종료", node, docker("kill", node).returncode, flush=True)
    time.sleep(12)
    report(x, jid)
    print("   다시 켬", docker("start", node).returncode, flush=True)
    wait(x, jid, 45)
    for _ in range(6):
        if x.running():
            wait(x, jid, 40)
            continue
        if x.job({"id": jid})["status"] == "done":
            break
        for _ in range(60):  # 꺼졌던 인덱서가 양쪽 검색에 돌아올 때까지
            if len(servers(x.a, "rep_main")) == len(servers(x.b, "rep_main")) == 2:
                break
            time.sleep(4)
        x.retry({"id": jid})
    assert report(x, jid)["status"] == "done"
    fields(x, jid)
elif step == "rest":  # 전체 기간을 다시: 이미 옮긴 것은 건너뛰고 나머지만
    x = app()
    jid = make(x, T0, T0 + 4 * DAY, max_events=100000)
    x.start({"id": jid})
    assert wait(x, jid)["status"] == "done"
    fields(x, jid)
elif step == "indextime":  # _time이 여러 해 전인 이벤트를 새로 넣고, 그때 색인된 것만 옮긴다. 그다음 앞서 색인된 것을 옮긴다
    t1 = int(time.time())
    a.rows("| makeresults count=200 | streamstats count as n | eval _time=%d-n*864000, user=\"늦게\".n | table _time n user | collect index=rep_main" % T0)
    for _ in range(30):
        r = a.rows("| tstats count where index=rep_main earliest=0 latest=2147483647 _index_earliest=%d" % t1)
        if r and int(r[0]["count"]) >= 200:
            break
        time.sleep(1)
    x = app()
    for e, l, n in ((t1, int(time.time()) + 1, 200), (T0, t1, None)):
        jid = make(x, e, l, "index", max_events=50000)
        x.start({"id": jid})
        j = wait(x, jid)
        assert j["status"] == "done" and (n is None or sum(v["sent"] for v in j["slices"]) == n)
        if n:
            fields(x, jid)
elif step == "final":
    w = "index=rep_main"
    print("  A", a.rows("| tstats count where %s by sourcetype" % w))
    print("  B", b.rows("| tstats count where %s by sourcetype" % w))
    print("  중복", b.rows("| tstats count where %s by rep_id | stats count as uniq sum(count) as total max(count) as most" % w))
    k = "search %s sourcetype=t_%s | eval k=md5(_raw.\"|\".host.\"|\".source.\"|\".strftime(_time,\"%%s.%%3N\").\"|\".date_hour.\"|\".date_year%s) | stats count dc(k) as uniq sum(eval(tonumber(substr(k,1,8),16))) as chk"
    ca, cb = (z.rows("search %s sourcetype=stash | eval k=md5(_raw.date_hour.date_year.host.source._time) | stats count dc(k) as uniq sum(eval(tonumber(substr(k,1,8),16))) as chk" % w) for z in (a, b))
    print("  내용 대조 stash", ca == cb, ca, cb)
    assert ca == cb
    for t, more in (("log", ""), ("csv", '."|".id."|".msg."|".coalesce(rare,"")'), ("json", '."|".mvindex(id,0)."|".mvindex(\'u.n\',0)."|".mvindex(\'tags{}\',0).mvindex(\'tags{}\',1)')):
        ra, rb = a.rows(k % (w, t, more)), b.rows(k % (w, t, more))
        print("  내용 대조", t, ra == rb, ra, rb)
        assert ra == rb and ra[0]["uniq"] == ra[0]["count"]
print("통과", step)
