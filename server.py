#!/usr/bin/env python3
"""로컬 웹 화면과 API. 실행: python3 server.py [--port 8765]"""
import argparse
import hmac
import json
import os
import secrets
import sys
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import engine
import receiver
import scan
from splunk import SplunkError

HERE = os.path.dirname(os.path.abspath(__file__))


class App:
    def __init__(self, folder):
        self.store, self.conn, self.servers = engine.Store(folder), None, None
        self.runners, self.scans, self.passed = {}, {}, {}
        self.lock = threading.Lock()

    def need(self):
        if not self.conn:
            raise SplunkError("먼저 A와 B에 연결하세요")
        return self.conn

    def running(self):
        return [j for j, r in self.runners.items() if r.thread.is_alive()]

    # ---- API ----
    def connect(self, d):
        if self.running():
            raise SplunkError("실행 중인 작업을 먼저 멈추세요")
        conn, out = engine.Conn(d["a"], d["b"]), {}
        for name, fn in (("a", conn.a.info), ("b", conn.b.info), ("hec", lambda: [conn.hec(i).check() for i in range(len(conn.hec_urls))][0])):
            try:
                out[name] = {"ok": True, "info": fn()}
            except Exception as e:
                out[name] = {"ok": False, "error": str(e)}
        if all(v["ok"] for v in out.values()):
            self.conn = conn
            self.servers = {"key": conn.key, "a": out["a"]["info"], "b": out["b"]["info"]}
            self.scans, self.passed = {}, {}
        return out

    def state(self, _):
        jobs = [dict(r) for r in self.store.run(
            "SELECT j.id, j.created, j.status, j.note, j.spec, COUNT(s.n) slices, SUM(s.state='done') done, "
            "SUM(s.expected) expected, SUM(s.sent+s.skipped) handled, SUM(CASE WHEN s.state='done' THEN s.total ELSE 0 END) verified "
            "FROM jobs j LEFT JOIN slices s ON s.job=j.id GROUP BY j.id ORDER BY j.created DESC")]
        for j in jobs:
            j["spec"] = json.loads(j["spec"])
        return {"connected": self.servers, "jobs": jobs}

    def indexes(self, _):
        c = self.need()
        f = lambda s: {r["index"]: int(r["c"]) for r in s.rows("| eventcount summarize=false index=* | stats sum(count) as c by index")}
        return {"a": f(c.a), "b": f(c.b)}

    def scan(self, d):
        c, e, l = self.need(), int(d["e"]), int(d["l"])
        if e >= l:
            raise SplunkError("시작 시각이 끝 시각보다 빨라야 합니다")
        cutoff = int(time.time())
        r = scan.scan(c.a, d["index"], e, l, cutoff)
        r["dest"] = scan.dest_status(c.b, d["dest"], e, l)
        srv = {"a": scan.servers(c.a, d["index"]), "b": scan.servers(c.b, d["dest"])}
        r["servers"] = srv
        sid = uuid.uuid4().hex[:12]
        self.scans[sid] = {"index": d["index"], "dest": d["dest"], "e": e, "l": l, "cutoff": cutoff, "servers": srv,
                           "plan": {s["sourcetype"]: s for s in r["sourcetypes"]}}
        return {"scan": sid, **r}

    def _pick(self, d):
        s = self.scans.get(d.get("scan"))
        if not s:
            raise SplunkError("조사 결과가 없습니다. 다시 조사하세요")
        sts = [t for t in d["sourcetypes"] if t in s["plan"]]
        if not sts:
            raise SplunkError("sourcetype을 하나 이상 고르세요")
        return s, {t: s["plan"][t] for t in sts}

    def peek(self, d):
        s, plan = self._pick(d)
        e, l = max(s["e"], int(d.get("e") or s["e"])), min(s["l"], int(d.get("l") or s["l"]))
        return scan.peek(self.need().a, s["index"], e, l, plan, self._options(d), s["dest"], s["cutoff"], str(d.get("text") or "").strip())

    def preview(self, d):
        s, plan = self._pick(d)
        opt = self._options(d)
        r = engine.preview(self.need(), s["index"], s["e"], s["l"], plan, opt, d["test"], s["cutoff"])
        for o in r["results"]:
            ok = o["found"] == o["sent"] and not o["receiver_missing"]
            self.passed[(d["scan"], o["sourcetype"], opt["receiver"])] = {"ok": ok, "same": o["same"] == o["sent"]}
        return r

    def _options(self, d):
        o = {**engine.DEFAULTS, **{k: v for k, v in d.get("options", {}).items() if k in engine.DEFAULTS}}
        for k in ("receiver", "track", "fill_date"):
            o[k] = bool(o[k])
        try:
            scan.zone(o["tz"])
        except ValueError:
            raise SplunkError("시간대가 올바르지 않습니다: %s" % o["tz"])
        for k, lo, hi in (("workers", 1, 8), ("max_events", 1000, 1_000_000), ("settle", 1, 3600), ("verify_timeout", 10, 86400)):
            o[k] = min(hi, max(lo, int(o[k])))
        for k in ("mb_per_sec", "gb_per_day"):
            o[k] = max(0.0, float(o[k] or 0))
        return o

    def create(self, d):
        c = self.need()
        s, plan = self._pick(d)
        opt = self._options(d)
        for st in plan:
            p = self.passed.get((d["scan"], st, opt["receiver"]))
            if not p or not p["ok"]:
                raise SplunkError("미리보기를 통과하지 못한 sourcetype입니다: %s" % st)
            if not p["same"] and not d.get("accept_diff"):
                raise SplunkError("미리보기에서 차이가 난 sourcetype이 있습니다. 확인 표시를 해야 만들 수 있습니다: %s" % st)
        dest = scan.dest_status(c.b, s["dest"], s["e"], s["l"], list(plan))
        if not dest["exists"]:
            raise SplunkError("B에 인덱스 %s가 없습니다" % s["dest"])
        if dest["existing"] and not d.get("accept_existing"):
            raise SplunkError("B의 이 기간에 이미 %d건이 있습니다. 확인 표시를 해야 만들 수 있습니다" % dest["existing"])
        sl = engine.make_slices(c.a, s["index"], s["e"], s["l"], list(plan), s["cutoff"], opt["max_events"])
        if not sl:
            raise SplunkError("옮길 이벤트가 없습니다")
        was, now = sum(p["count"] for p in plan.values()), sum(x[2] for x in sl)
        gone = [n for side, sp, i in (("a", c.a, s["index"]), ("b", c.b, s["dest"]))
                for n in set(s["servers"][side]) - set(scan.servers(sp, i))]
        if gone or was != now:
            raise SplunkError("조사 때와 상태가 다릅니다(조사 %d건, 지금 %d건%s). 인덱서가 모두 켜져 있는지 확인하고 다시 조사하세요"
                              % (was, now, ", 빠진 인덱서 " + ", ".join(gone) if gone else ""))
        jid = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
        spec = {k: s[k] for k in ("index", "dest", "e", "l", "cutoff")}
        spec.update(sourcetypes=list(plan), options=opt, conn=c.key, servers_b=s["servers"]["b"])
        st = self.store
        with st.lock:
            st.db.execute("BEGIN")
            st.db.execute("INSERT INTO jobs(id,created,status,spec,plan) VALUES(?,?,?,?,?)",
                          (jid, time.time(), "ready", json.dumps(spec), json.dumps(plan)))
            st.db.executemany("INSERT INTO slices(job,n,e,l,expected) VALUES(?,?,?,?,?)",
                              [(jid, i, *x) for i, x in enumerate(sl)])
            st.db.execute("COMMIT")
        return {"id": jid, "slices": len(sl)}

    def job(self, d):
        j = self.store.job(d["id"])
        j["plan"] = {k: {"count": v["count"], "avg_bytes": v["avg_bytes"]} for k, v in j["plan"].items()}
        j["slices"] = [dict(r) for r in self.store.run("SELECT * FROM slices WHERE job=? ORDER BY n", d["id"])]
        return j

    def _launch(self, jid):
        with self.lock:
            if self.running():
                raise SplunkError("한 번에 한 작업만 실행할 수 있습니다")
            r = engine.Runner(self.store, self.need(), jid)
            self.runners[jid] = r
            r.start()
        return {}

    def start(self, d):
        return self._launch(d["id"])

    def pause(self, d):
        r = self.runners.get(d["id"])
        if r:
            r.pause()
        return {}

    def _idle(self, jid):
        if jid in self.running():
            raise SplunkError("작업을 먼저 멈추세요")
        self.need()

    def retry(self, d):
        self._idle(d["id"])
        engine.retry(self.store, d["id"])
        return self._launch(d["id"])

    def recheck(self, d):
        self._idle(d["id"])
        engine.recheck(self.store, d["id"])
        return self._launch(d["id"])

    def fields(self, d):
        j = self.store.job(d["id"])
        if j["spec"]["conn"] != self.need().key:
            raise SplunkError("이 작업은 다른 접속으로 만들었습니다")
        return {"rows": engine.verify_fields(self.conn, j)}


API = {"connect", "state", "indexes", "scan", "peek", "preview", "create", "job", "start", "pause", "retry", "recheck", "fields"}


def handler(app, token, port):
    hosts = {"127.0.0.1:%d" % port, "localhost:%d" % port}

    class H(BaseHTTPRequestHandler):
        def out(self, code, body, kind="application/json; charset=utf-8", extra=()):
            self.send_response(code)
            for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                         ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                         ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                                                     "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'"), *extra):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def fail(self, code, msg):
            self.out(code, json.dumps({"error": msg}, ensure_ascii=False).encode())

        def do_GET(self):
            if self.headers.get("Host") not in hosts:
                return self.fail(403, "허용되지 않은 주소입니다")
            if self.path == "/":
                with open(os.path.join(HERE, "index.html"), encoding="utf-8") as f:
                    return self.out(200, f.read().replace("__TOKEN__", token).encode(), "text/html; charset=utf-8")
            if self.path == "/replicator_receiver.tgz":
                return self.out(200, receiver.build(), "application/gzip",
                                [("Content-Disposition", 'attachment; filename="replicator_receiver.tgz"')])
            self.fail(404, "없는 주소입니다")

        def do_POST(self):
            # 다른 웹사이트가 이 로컬 서버를 부르지 못하게 주소와 토큰을 모두 확인한다
            if self.headers.get("Host") not in hosts or not hmac.compare_digest(self.headers.get("X-Token", ""), token):
                return self.fail(403, "페이지를 새로고침하세요")
            name = self.path.removeprefix("/api/")
            if name not in API:
                return self.fail(404, "없는 기능입니다")
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n > 1_000_000:
                    raise SplunkError("요청이 너무 큽니다")
                r = getattr(app, name)(json.loads(self.rfile.read(n) or b"{}"))
                self.out(200, json.dumps(r, ensure_ascii=False).encode())
            except SplunkError as e:
                self.fail(400, str(e))
            except (KeyError, ValueError, TypeError) as e:
                self.fail(400, "입력이 올바르지 않습니다: %s: %s" % (type(e).__name__, e))
            except BrokenPipeError:
                pass
            except Exception as e:
                sys.excepthook(*sys.exc_info())
                self.fail(500, "내부 오류: %s: %s" % (type(e).__name__, e))

        def log_message(self, *a):
            pass

    return H


def main():
    p = argparse.ArgumentParser(description="Splunk A→B 데이터 복제기")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--data", default=os.path.join(HERE, "data"), help="작업 기록 폴더")
    p.add_argument("--no-open", action="store_true", help="브라우저를 열지 않음")
    a = p.parse_args()
    app = App(a.data)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), handler(app, secrets.token_urlsafe(24), a.port))
    srv.daemon_threads = True
    url = "http://127.0.0.1:%d/" % a.port
    print("Splunk 복제기: %s  (끝내기: Ctrl+C)" % url, flush=True)
    if not a.no_open:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        for r in app.runners.values():
            r.pause("도구를 종료했습니다")
        for r in app.runners.values():
            r.thread.join(20)


if __name__ == "__main__":
    main()
