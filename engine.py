"""복제 작업 엔진.

구간 상태: pending → reading → sending → sent → done
          failed(확실한 실패) / unsure(받았는지 모름) / mismatch(검증 불일치)
보낼 이벤트는 먼저 spool 파일에 모두 적고 A의 건수와 맞을 때만 전송한다.
"""
import datetime
import itertools
import json
import os
import sqlite3
import threading
import time
import uuid

import scan
from splunk import Hec, Splunk, SplunkError, Uncertain, q

HOUR = 3600
BATCH_EVENTS, BATCH_BYTES = 1000, 1_000_000
DEFAULTS = {"receiver": True, "track": True, "fill_date": False, "tz": "Asia/Seoul", "workers": 2,
            "max_events": 100_000, "mb_per_sec": 0, "gb_per_day": 0, "settle": 60, "verify_timeout": 600}

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, created REAL, status TEXT, note TEXT DEFAULT '',
  spec TEXT, plan TEXT);
CREATE TABLE IF NOT EXISTS slices(job TEXT, n INTEGER, e INTEGER, l INTEGER, expected INTEGER,
  state TEXT DEFAULT 'pending', baseline INTEGER, total INTEGER DEFAULT 0, blank INTEGER DEFAULT 0,
  acked INTEGER DEFAULT 0, inflight INTEGER DEFAULT 0, sent INTEGER DEFAULT 0, skipped INTEGER DEFAULT 0,
  bytes INTEGER DEFAULT 0, found INTEGER, dup INTEGER DEFAULT 0, sent_at REAL, note TEXT DEFAULT '',
  PRIMARY KEY(job, n));
CREATE TABLE IF NOT EXISTS usage(day TEXT, dest TEXT, bytes INTEGER, PRIMARY KEY(day, dest));
"""


class Paused(Exception):
    pass


class Store:
    def __init__(self, folder):
        os.makedirs(folder, mode=0o700, exist_ok=True)
        os.chmod(folder, 0o700)
        self.folder, self.lock = folder, threading.RLock()
        self.db = sqlite3.connect(os.path.join(folder, "jobs.db"), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        # 도구가 죽었던 작업 정리
        self.run("UPDATE slices SET state='pending' WHERE state='reading'")
        self.run("UPDATE jobs SET status='paused', note='도구가 종료되어 멈췄습니다' WHERE status='running'")

    def run(self, sql, *a):
        with self.lock:
            return self.db.execute(sql, a).fetchall()

    def set(self, job, n, **kw):
        self.run("UPDATE slices SET %s WHERE job=? AND n=?" % ",".join(k + "=?" for k in kw), *kw.values(), job, n)

    def job(self, jid):
        r = self.run("SELECT * FROM jobs WHERE id=?", jid)
        if not r:
            raise SplunkError("작업이 없습니다: %s" % jid)
        d = dict(r[0])
        d["spec"], d["plan"] = json.loads(d["spec"]), json.loads(d["plan"])
        return d

    def spool(self, job, n):
        return os.path.join(self.folder, "%s-%d.spool" % (job, n))


class Conn:
    """A·B 접속 정보. 비밀값은 메모리에만 둔다."""

    def __init__(self, a, b):
        self.a = Splunk(a["url"], a.get("user"), a.get("password"), a.get("token"), a.get("verify", True))
        self.b = Splunk(b["url"], b.get("user"), b.get("password"), b.get("token"), b.get("verify", True))
        self.hec_urls = [u.strip() for u in b["hec_url"].split(",") if u.strip()]
        if not self.hec_urls:
            raise SplunkError("HEC 주소를 입력하세요")
        self.hec_token, self.hec_verify = b["hec_token"], b.get("verify", True)
        self.key = self.a.url + " > " + self.b.url

    def hec(self, i=0):
        return Hec(self.hec_urls[i % len(self.hec_urls)], self.hec_token, self.hec_verify)


def make_slices(a, index, e, l, sts, cutoff, most):
    """1시간 단위로 나누고, most건을 넘는 구간은 1분·1초로 더 나눈다."""
    def split(e, l, span, out):
        rows = a.rows("| tstats count where %s by _time span=%ds | eval t=_time" % (
            scan.where(index, e, l, sts, cutoff), span))
        cur = None
        for r in sorted(rows, key=lambda r: float(r["t"])):
            t, c = int(float(r["t"])), int(r["count"])
            s, f = max(t, e), min(t + span, l)
            if c > most and span > 1:
                cur = None
                split(s, f, 60 if span == HOUR else 1, out)
            elif cur and cur[2] + c <= most and f - cur[0] <= 24 * HOUR:
                cur[1], cur[2] = f, cur[2] + c
            else:
                cur = [s, f, c]
                out.append(cur)
        return out
    return split(e, l, HOUR, [])


def count_b(b, spec, e, l):
    r = b.rows("| tstats count where %s" % scan.where(spec["dest"], e, l, spec["sourcetypes"]))
    return int(r[0]["count"]) if r else 0


def ids_b(b, spec, e, l):
    return {r["rep_id"]: int(r["count"]) for r in b.search("| tstats count where %s rep_src=%s by rep_id" % (
        scan.where(spec["dest"], e, l, spec["sourcetypes"]), q(spec["index"])))}


def preview(conn, index, e, l, plan, opt, test, cutoff, n=5):
    """sourcetype마다 n건을 B의 시험 인덱스로 보내 양쪽 검색 결과를 비교한다."""
    if not conn.b.rows("| eventcount summarize=false index=%s" % q(scan.check_index(test))):
        raise SplunkError("B에 시험 인덱스 %s가 없습니다" % test)
    tag = "preview-" + uuid.uuid4().hex[:10]
    opt = {**opt, "track": True}
    src, body = {}, []
    for st in plan:
        for ev in conn.a.rows("search %s | head %d | eval rep_t=_time | fields *, _raw, rep_t, _sourcetype" % (
                scan.where(index, e, l, [st], cutoff), n)):
            made = scan.envelope(ev, plan, opt, test, index, tag)
            if made:
                body.append(made[0])
                src[made[1]] = ev
    if not src:
        raise SplunkError("보낼 표본이 없습니다")
    h = conn.hec()
    try:
        h.send(b"\n".join(body))
    except Uncertain as x:
        raise SplunkError(str(x)) from x
    finally:
        h.close()
    got = {}
    for _ in range(40):
        got = {r["rep_id"]: r for r in conn.b.rows("search index=%s rep_job::%s | eval rep_t=_time | fields *, _raw, rep_t" % (q(test), tag))
               if r.get("rep_id")}
        if len(got) >= len(src):
            break
        time.sleep(1.5)
    out = {}
    for rid, ev in src.items():
        st = ev.get("_sourcetype") or ev["sourcetype"]
        o = out.setdefault(st, {"sourcetype": st, "sent": 0, "found": 0, "same": 0, "diffs": {}, "receiver_missing": False})
        o["sent"] += 1
        r = got.get(rid)
        if not r:
            continue
        o["found"] += 1
        if r["sourcetype"] == scan.RECEIVER or r.get("rep_st"):
            o["receiver_missing"] = True
        ok = True
        for f in sorted(set(ev) | set(r)):
            if (f.startswith("_") and f != "_raw") or f in scan.TRACK[:3] or f in ("index", "splunk_server", "splunk_server_group"):
                continue
            if ev.get(f) != r.get(f):
                ok = False
                if len(o["diffs"]) < 40:
                    o["diffs"].setdefault(f, [ev.get(f), r.get(f)])
        o["same"] += ok
    return {"tag": tag, "results": list(out.values())}


class Runner:
    def __init__(self, store, conn, jid):
        self.s, self.conn, self.jid = store, conn, jid
        j = store.job(jid)
        self.spec, self.plan = j["spec"], j["plan"]
        self.opt = {**DEFAULTS, **self.spec["options"]}
        if self.spec["conn"] != conn.key:
            raise SplunkError("이 작업은 다른 접속으로 만들었습니다: %s" % self.spec["conn"])
        self.stop, self.fails = threading.Event(), 0
        self.held, self.tries = set(), {}
        self.busy, self.pace, self.next_at = 0, threading.Lock(), 0.0
        self.why = "사용자가 멈췄습니다"

    def start(self):
        self.s.run("UPDATE jobs SET status='running', note='' WHERE id=?", self.jid)
        self.thread = threading.Thread(target=self._main, daemon=True)
        self.thread.start()

    def pause(self, why="사용자가 멈췄습니다"):
        self.why = why
        self.stop.set()

    def _wait(self, sec):
        if self.stop.wait(sec):
            raise Paused()

    def _main(self):
        self.s.run("UPDATE slices SET state='pending' WHERE job=? AND state='reading'", self.jid)
        self.busy = max(1, min(8, int(self.opt["workers"])))
        ts = [threading.Thread(target=self._worker, args=(i,), daemon=True) for i in range(self.busy)]
        ts.append(threading.Thread(target=self._verifier, daemon=True))
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        left = self.s.run("SELECT COUNT(*) c FROM slices WHERE job=? AND state!='done'", self.jid)[0]["c"]
        if self.stop.is_set():
            st, note = "paused", self.why
        elif left:
            st, note = "attention", "확인이 필요한 구간이 %d개 있습니다" % left
        else:
            st, note = "done", ""
            try:
                more = self._more_in_a()
                if more > 0:
                    st, note = "attention", "A의 이 기간에 작업보다 %d건이 더 있습니다. 같은 조건으로 새 작업을 만들면 빠진 것만 옮깁니다" % more
            except SplunkError as e:
                st, note = "attention", "모든 구간은 옮겼지만 A 전체 건수를 다시 확인하지 못했습니다: %s" % e
        self.s.run("UPDATE jobs SET status=?, note=? WHERE id=?", st, note, self.jid)

    def _take(self):
        with self.s.lock:
            r = self.s.run("SELECT * FROM slices WHERE job=? AND state IN('pending','sending','unsure') AND n NOT IN "
                           "(SELECT value FROM json_each(?)) ORDER BY n LIMIT 1", self.jid, json.dumps(list(self.held)))
            if r:
                self.held.add(r[0]["n"])
                return dict(r[0])

    def _worker(self, i):
        hec = self.conn.hec(i)
        try:
            while not self.stop.is_set():
                x = self._take()
                if not x:
                    return
                try:
                    self._slice(x, hec)
                    self.fails = 0
                except Paused:
                    return
                except Uncertain as e:
                    self.s.set(self.jid, x["n"], state="unsure", note=str(e))
                    self._failed()
                    at = self.s.run("SELECT acked FROM slices WHERE job=? AND n=?", self.jid, x["n"])[0]["acked"]
                    was, times = self.tries.get(x["n"], (-1, 0))
                    times = 1 if at > was else times + 1  # 진전이 있었으면 다시 센다
                    self.tries[x["n"]] = max(at, was), times
                    if times < 3:  # B를 확인한 뒤 빠진 것만 이어 보낸다
                        with self.s.lock:
                            self.held.discard(x["n"])
                except Exception as e:  # 한 구간의 실패로 작업 전체가 죽지 않게 한다
                    self.s.set(self.jid, x["n"], state="failed",
                               note=str(e) if isinstance(e, SplunkError) else "%s: %s" % (type(e).__name__, e))
                    self._failed()
        finally:
            hec.close()
            with self.s.lock:
                self.busy -= 1

    def _failed(self):
        self.fails += 1
        if self.fails >= 5:
            self.pause("구간 5개가 연달아 실패해 자동으로 멈췄습니다")

    # ---- 구간 하나 ----
    def _slice(self, x, hec):
        n, e, l = x["n"], x["e"], x["l"]
        path = self.s.spool(self.jid, n)
        skip, start = set(), x["acked"]
        if x["state"] == "pending" or not os.path.exists(path):
            if x["state"] != "pending" and not self.opt["track"]:
                raise SplunkError("보낸 기록 파일이 없고 추적 필드도 없어 이어 보낼 수 없습니다")
            fresh = x["state"] == "pending"
            self.s.set(self.jid, n, state="reading", note="")
            x.update(self._read(x, path))
            if not fresh:
                x["state"] = "unsure"
            start = 0
        if x["state"] == "unsure" or x["inflight"]:
            self.s.set(self.jid, n, state="unsure", note="B에 어디까지 저장됐는지 확인 중")
            have = self._settle(x, path)
            if self.opt["track"]:
                start = 0
            else:
                start = self._offset(x, have)
        if self.opt["track"]:
            skip = set(ids_b(self.conn.b, self.spec, e, l))
            self._b_whole()
        self._send(x, path, start, skip, hec)

    def _read(self, x, path):
        n, e, l, cut = x["n"], x["e"], x["l"], self.spec["cutoff"]
        base = x["baseline"]
        if base is None:
            base = count_b(self.conn.b, self.spec, e, l)
            self._b_whole()
        w = scan.where(self.spec["index"], e, l, self.spec["sourcetypes"], cut)
        err = ""
        for attempt in range(3):
            if attempt:
                self._wait(5 * attempt)
            try:
                r = self.conn.a.rows("| tstats count where " + w)
                want = int(r[0]["count"]) if r else 0
                if want < x["expected"]:
                    raise SplunkError("작업을 만들 때 %d건이던 구간이 지금은 %d건입니다. A의 인덱서가 모두 켜져 있는지 확인하세요"
                                      % (x["expected"], want))
                got = blank = size = 0
                with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600), "wb") as f:
                    for ev in self.conn.a.search(scan.export_spl(self.spec["index"], e, l, self.spec["sourcetypes"], self.plan, cut)):
                        if self.stop.is_set():
                            self.s.set(self.jid, n, state="pending")
                            raise Paused()
                        got += 1
                        made = scan.envelope(ev, self.plan, self.opt, self.spec["dest"], self.spec["index"], self.jid)
                        if made is None:
                            blank += 1
                            continue
                        f.write(b"%s\t%d\t%s\n" % ((made[1] or "-").encode(), made[2], made[0]))
                        size += made[2]
                if got == want:
                    v = {"baseline": base, "total": got - blank, "blank": blank, "bytes": size, "expected": want}
                    self.s.set(self.jid, n, **v)
                    return v
                err = "A 건수 %d건 중 %d건만 읽힘" % (want, got)
            except SplunkError as ex:
                err = str(ex)
        raise SplunkError("읽기 실패(보내지 않음): " + err)

    def _b_whole(self):
        """B의 인덱서가 빠진 상태의 건수로 판단하면 이미 있는 이벤트를 다시 보내게 된다."""
        gone = set(self.spec["servers_b"]) - set(scan.servers(self.conn.b, self.spec["dest"]))
        if gone:
            raise SplunkError("B의 인덱서가 검색에서 빠져 있습니다: %s. 복구된 뒤 다시 하세요" % ", ".join(sorted(gone)))

    def _more_in_a(self):
        """작업을 만들 때 일부 인덱서가 빠져 적게 세었는지 끝에서 다시 확인한다."""
        s = self.spec
        r = self.conn.a.rows("| tstats count where " + scan.where(s["index"], s["e"], s["l"], s["sourcetypes"], s["cutoff"]))
        had = self.s.run("SELECT SUM(expected) c FROM slices WHERE job=?", self.jid)[0]["c"]
        return (int(r[0]["count"]) if r else 0) - had

    def _settle(self, x, path):
        """B의 건수가 settle초 동안 그대로이고, B가 받았다고 답한 이벤트가 모두 검색될 때까지 기다린다.
        색인이 밀려 있을 때 판단하면 곧 나타날 이벤트를 다시 보내 중복이 생긴다.
        받았다던 이벤트가 verify_timeout이 지나도 없으면 인덱서와 함께 사라진 것으로 보고 넘어간다."""
        last, since, begin = None, time.time(), time.time()
        patience = self.opt["verify_timeout"]
        end = begin + patience + max(600, self.opt["settle"] * 5)
        while time.time() < end:
            c = count_b(self.conn.b, self.spec, x["e"], x["l"])
            if c != last:
                last, since = c, time.time()
            elif time.time() - since >= self.opt["settle"]:
                self._b_whole()
                late = self._unseen(x, path, c)
                if not late or time.time() - begin > patience:
                    return c
                self.s.set(self.jid, x["n"], note="B가 받았다고 답한 %d건이 아직 검색되지 않아 기다리는 중" % late)
            self._wait(min(5, max(1, self.opt["settle"] / 3)))
        raise SplunkError("B의 이 구간 건수가 계속 바뀌어 확인할 수 없습니다(다른 수집이 있는지 확인)")

    def _unseen(self, x, path, count):
        """B가 받았다고 답했지만 아직 검색되지 않는 이벤트 수."""
        if not x["acked"]:
            return 0
        if not self.opt["track"]:
            return max(0, x["acked"] - (count - x["baseline"]))
        have = ids_b(self.conn.b, self.spec, x["e"], x["l"])
        with open(path, "rb") as f:
            return sum(line.split(b"\t", 1)[0].decode() not in have for line in itertools.islice(f, x["acked"]))

    def _offset(self, x, have):
        delta = have - x["baseline"]
        if delta == x["acked"]:
            return x["acked"]
        if delta == x["acked"] + x["inflight"]:
            x["sent"] += x["inflight"]  # 응답만 못 받았고 저장은 됐다
            return x["acked"] + x["inflight"]
        raise SplunkError("B에 늘어난 건수(%d)가 보낸 기록(%d 또는 %d)과 맞지 않아 다시 보내지 않았습니다" % (
            delta, x["acked"], x["acked"] + x["inflight"]))

    def _send(self, x, path, start, skip, hec):
        n = x["n"]
        self.s.set(self.jid, n, state="sending", acked=start, inflight=0, note="")
        pos, batch, size, raw, sent, skipped = 0, [], 0, 0, 0, 0

        def flush():
            nonlocal batch, size, raw, sent
            if batch:
                self._throttle(raw)
                self.s.set(self.jid, n, inflight=pos - done)
                hec.send(b"\n".join(batch), self._wait_send)
                sent += len(batch)
                self._use(raw)
            self.s.set(self.jid, n, acked=pos, inflight=0, sent=sent0 + sent, skipped=skipped)
            batch, size, raw = [], 0, 0

        done = start
        sent0 = 0 if start == 0 else x["sent"]
        with open(path, "rb") as f:
            for line in f:
                if pos < start:
                    pos += 1
                    continue
                rid, rl, body = line.rstrip(b"\n").split(b"\t", 2)
                pos += 1
                if rid.decode() in skip:
                    skipped += 1
                    continue
                batch.append(body)
                size += len(body)
                raw += int(rl)
                if len(batch) >= BATCH_EVENTS or size >= BATCH_BYTES:
                    flush()
                    done = pos
                    if self.stop.is_set():
                        raise Paused()
        flush()
        self.s.set(self.jid, n, state="sent", sent_at=time.time())

    def _wait_send(self, sec):
        # 전송 중에는 멈춤 요청이 와도 이 묶음의 결과를 확인하고 끝낸다
        time.sleep(sec)

    def _throttle(self, size):
        cap = float(self.opt["gb_per_day"] or 0) * 1e9
        while cap and self._used() + size > cap and self._used():
            self.s.run("UPDATE jobs SET note='하루 한도에 도달해 자정까지 기다립니다' WHERE id=?", self.jid)
            self._wait(30)
        if cap:
            self.s.run("UPDATE jobs SET note='' WHERE id=? AND status='running'", self.jid)
        rate = float(self.opt["mb_per_sec"] or 0) * 1e6
        if rate:
            with self.pace:
                now = time.time()
                at = max(now, self.next_at)
                self.next_at = at + size / rate
            self._wait(max(0, at - now))

    def _day(self):
        return datetime.date.today().isoformat()

    def _used(self):
        r = self.s.run("SELECT bytes FROM usage WHERE day=? AND dest=?", self._day(), self.conn.b.url)
        return r[0]["bytes"] if r else 0

    def _use(self, size):
        self.s.run("INSERT INTO usage VALUES(?,?,?) ON CONFLICT(day,dest) DO UPDATE SET bytes=bytes+excluded.bytes",
                   self._day(), self.conn.b.url, size)

    # ---- 검증 ----
    def _verifier(self):
        tried = {}
        while not self.stop.is_set():
            rows = [dict(r) for r in self.s.run("SELECT * FROM slices WHERE job=? AND state='sent' ORDER BY n", self.jid)]
            if not rows and self.busy <= 0:
                return
            for x in rows:
                if self.stop.is_set():
                    return
                if time.time() < tried.get(x["n"], 0):
                    continue
                try:
                    self._verify(x)
                except SplunkError as e:
                    self.s.set(self.jid, x["n"], note="검증 재시도: %s" % e)
                    if time.time() - x["sent_at"] > self.opt["verify_timeout"]:
                        self.s.set(self.jid, x["n"], state="mismatch")
                tried[x["n"]] = time.time() + 3
            self.stop.wait(1)

    def _verify(self, x):
        n, path = x["n"], self.s.spool(self.jid, x["n"])
        late = time.time() - x["sent_at"] > self.opt["verify_timeout"]
        if self.opt["track"]:
            r = self.conn.b.rows("| tstats count where %s rep_src=%s by rep_id | stats count as u sum(count) as c" % (
                scan.where(self.spec["dest"], x["e"], x["l"], self.spec["sourcetypes"]), q(self.spec["index"])))
            found, copies = int(r[0]["u"] or 0) if r else 0, int(r[0].get("c") or 0) if r else 0
            dup = copies - found
            ok = found >= x["total"]
            if ok and os.path.exists(path):
                have = ids_b(self.conn.b, self.spec, x["e"], x["l"])
                with open(path, "rb") as f:
                    mine = [line.split(b"\t", 1)[0].decode() for line in f]
                found, dup = sum(i in have for i in mine), sum(have.get(i, 1) - 1 for i in mine)
                ok = found == x["total"]
        else:
            found, dup = count_b(self.conn.b, self.spec, x["e"], x["l"]) - x["baseline"], 0
            ok = found == x["total"]
            if found > x["total"]:
                dup, late = found - x["total"], True
        if ok and not dup:
            self.s.set(self.jid, n, state="done", found=found, dup=0, note="")
            if os.path.exists(path):
                os.remove(path)
        elif ok or late:
            self.s.set(self.jid, n, state="mismatch", found=found, dup=dup,
                       note="중복 %d건" % dup if dup else "B에서 %d건이 보이지 않음" % (x["total"] - found))
        else:
            self.s.set(self.jid, n, found=found, dup=dup)


def retry(store, jid):
    """문제 구간을 다음 실행에서 다시 처리하게 한다."""
    track = {**DEFAULTS, **store.job(jid)["spec"]["options"]}["track"]
    store.run("UPDATE slices SET state='pending' WHERE job=? AND state='failed' AND acked=0 AND inflight=0", jid)
    store.run("UPDATE slices SET state='unsure' WHERE job=? AND state='failed'", jid)
    if track:  # 중복은 다시 보내도 줄지 않으므로 다시 확인만 한다
        store.run("UPDATE slices SET state='unsure' WHERE job=? AND state='mismatch' AND dup=0", jid)
    store.run("UPDATE slices SET state='sent', sent_at=? WHERE job=? AND state='mismatch'", time.time(), jid)


def recheck(store, jid):
    store.run("UPDATE slices SET state='sent', sent_at=? WHERE job=? AND state IN('done','mismatch')", time.time(), jid)


def verify_fields(conn, job):
    """작업 기간 전체에서 필드별 이벤트 수를 인덱스 기준으로 비교한다."""
    s, out = job["spec"], []
    track = {**DEFAULTS, **s["options"]}["track"]
    for st, p in job["plan"].items():
        fs = ["host", "source"] + sorted(p["fields"])
        for i in range(0, len(fs), 50):
            part = fs[i:i + 50]
            agg = " ".join('count("%s") as c%d' % (f, n) for n, f in enumerate(part))
            wa = scan.where(s["index"], s["e"], s["l"], [st], s["cutoff"])
            wb = scan.where(s["dest"], s["e"], s["l"], [st]) + (" rep_src=" + q(s["index"]) if track else "")
            a = (conn.a.rows("| tstats %s where %s" % (agg, wa)) or [{}])[0]
            b = (conn.b.rows("| tstats %s where %s" % (agg, wb)) or [{}])[0]
            for n, f in enumerate(part):
                out.append({"sourcetype": st, "field": f, "a": int(a.get("c%d" % n) or 0), "b": int(b.get("c%d" % n) or 0)})
    return out
