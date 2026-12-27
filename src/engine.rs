//! 복제 작업 엔진.
//!
//! 구간 상태: pending → reading → sending → sent → done
//!           failed(확실한 실패) / unsure(받았는지 모름) / mismatch(검증 불일치)
//! 보낼 이벤트는 먼저 spool 파일에 모두 적고 A의 건수와 맞을 때만 전송한다.
use crate::scan::{self, filter, Cut, int, num, one, text, Ids, Plan};
use crate::splunk::{check_index, q, Hec, Splunk};
use crate::{fail, lock, now, Fail, Opt, Res, Row};
use indexmap::IndexMap;
use rusqlite::{params, types::ValueRef, Connection, Params};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

const HOUR: i64 = 3600;
const BATCH_EVENTS: usize = 1000;
const BATCH_BYTES: usize = 1_000_000;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, created REAL, status TEXT, note TEXT DEFAULT '',
  spec TEXT, plan TEXT);
CREATE TABLE IF NOT EXISTS slices(job TEXT, n INTEGER, e INTEGER, l INTEGER, expected INTEGER,
  state TEXT DEFAULT 'pending', baseline INTEGER, total INTEGER DEFAULT 0, blank INTEGER DEFAULT 0,
  acked INTEGER DEFAULT 0, inflight INTEGER DEFAULT 0, sent INTEGER DEFAULT 0, skipped INTEGER DEFAULT 0,
  bytes INTEGER DEFAULT 0, found INTEGER, dup INTEGER DEFAULT 0, sent_at REAL, note TEXT DEFAULT '',
  PRIMARY KEY(job, n));
CREATE TABLE IF NOT EXISTS usage(day TEXT, dest TEXT, bytes INTEGER, PRIMARY KEY(day, dest));
";

#[derive(Clone, Serialize, Deserialize)]
pub struct Spec {
    pub index: String,
    pub dest: String,
    pub e: i64,
    pub l: i64,
    /// 색인 시각의 끝(제외)
    pub cutoff: i64,
    /// 색인 시각의 시작(포함). 0이면 이벤트 시각으로 고른 작업
    #[serde(default)]
    pub ifrom: i64,
    pub sourcetypes: Vec<String>,
    pub options: Opt,
    pub conn: String,
    pub servers_b: Vec<String>,
}

impl Spec {
    pub fn cut(&self) -> Cut {
        Cut { from: self.ifrom, to: self.cutoff }
    }
}

pub struct Job {
    pub id: String,
    pub created: f64,
    pub status: String,
    pub note: String,
    pub spec: Spec,
    pub plan: Plan,
}

pub struct Store {
    folder: PathBuf,
    db: Mutex<Connection>,
}

impl Store {
    pub fn open(folder: &Path) -> Res<Store> {
        let db = Connection::open(folder.join("jobs.db"))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.execute_batch(SCHEMA)?;
        // 도구가 죽었던 작업 정리
        db.execute("UPDATE slices SET state='pending' WHERE state='reading'", [])?;
        db.execute("UPDATE jobs SET status='paused', note='도구가 종료되어 멈췄습니다' WHERE status='running'", [])?;
        Ok(Store { folder: folder.into(), db: Mutex::new(db) })
    }

    pub fn exec(&self, sql: &str, p: impl Params) -> Res<()> {
        lock(&self.db).execute(sql, p)?;
        Ok(())
    }

    /// 행을 JSON 객체로 돌려준다.
    pub fn rows(&self, sql: &str, p: impl Params) -> Res<Vec<Row>> {
        let db = lock(&self.db);
        let mut st = db.prepare_cached(sql)?;
        let names: Vec<String> = st.column_names().map(String::from).collect();
        let r = st.query_map(p, |r| {
            let mut m = Row::new();
            for (i, n) in names.iter().enumerate() {
                m.insert(n.clone(), match r.get_ref(i)? {
                    ValueRef::Integer(v) => v.into(),
                    ValueRef::Real(v) => v.into(),
                    ValueRef::Text(v) => String::from_utf8_lossy(v).into(),
                    _ => Value::Null,
                });
            }
            Ok(m)
        })?;
        Ok(r.collect::<Result<_, _>>()?)
    }

    pub fn job(&self, id: &str) -> Res<Job> {
        let Some(r) = self.rows("SELECT * FROM jobs WHERE id=?", [id])?.pop() else { return fail(format!("작업이 없습니다: {id}")) };
        let bad = |e: serde_json::Error| Fail::Splunk(format!("작업 기록을 읽을 수 없습니다: {e}"));
        Ok(Job { id: id.into(), created: num(&r, "created"), status: text(&r, "status").into(), note: text(&r, "note").into(),
            spec: serde_json::from_str(text(&r, "spec")).map_err(bad)?, plan: serde_json::from_str(text(&r, "plan")).map_err(bad)? })
    }

    pub fn create(&self, id: &str, spec: &Spec, plan: &Plan, slices: &[Slot]) -> Res<()> {
        let mut db = lock(&self.db);
        let t = db.transaction()?;
        t.execute("INSERT INTO jobs(id,created,status,spec,plan) VALUES(?,?,'ready',?,?)",
            params![id, now(), json!(spec).to_string(), json!(plan).to_string()])?;
        for (n, s) in slices.iter().enumerate() {
            t.execute("INSERT INTO slices(job,n,e,l,expected) VALUES(?,?,?,?,?)", params![id, n as i64, s.e, s.l, s.count])?;
        }
        Ok(t.commit()?)
    }

    fn spool(&self, job: &str, n: i64) -> PathBuf {
        self.folder.join(format!("{job}-{n}.spool"))
    }
}

/// A·B 접속 정보. 비밀값은 메모리에만 둔다.
pub struct Conn {
    pub a: Splunk,
    pub b: Splunk,
    hec_urls: Vec<String>,
    hec_token: String,
    hec_verify: bool,
    pub key: String,
}

impl Conn {
    pub fn new(a: &Value, b: &Value) -> Res<Conn> {
        let (x, y) = (Splunk::new(a)?, Splunk::new(b)?);
        let hec_urls: Vec<String> = b["hec_url"].as_str().unwrap_or("").split(',').map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect();
        if hec_urls.is_empty() {
            return fail("HEC 주소를 입력하세요");
        }
        let key = format!("{} > {}", x.url, y.url);
        Ok(Conn { a: x, b: y, hec_urls, hec_token: b["hec_token"].as_str().unwrap_or("").into(), hec_verify: b["verify"].as_bool().unwrap_or(true), key })
    }

    pub fn hec(&self, i: usize) -> Res<Hec> {
        Hec::new(&self.hec_urls[i % self.hec_urls.len()], &self.hec_token, self.hec_verify)
    }

    pub fn check_hec(&self) -> Res<Value> {
        let mut last = Value::Null;
        for i in 0..self.hec_urls.len() {
            last = self.hec(i)?.check()?;
        }
        Ok(last)
    }
}

/// 시간 구간과 A의 건수
pub struct Slot {
    pub e: i64,
    pub l: i64,
    pub count: i64,
}

/// 1시간 단위로 나누고, most건을 넘는 구간은 1분·1초로 더 나눈다. 이어진 작은 구간은 하루까지 합친다.
/// 색인 시각으로 고르면 _time이 여러 해에 드문드문 흩어질 수 있어 30일까지 합친다.
pub fn make_slices(a: &Splunk, index: &str, e: i64, l: i64, sts: &[String], cut: Cut, most: i64) -> Res<Vec<Slot>> {
    let mut out = Vec::new();
    let wide = if cut.from > 0 { 30 * 24 * HOUR } else { 24 * HOUR };
    split(&mut |e, l, span| {
        let r = a.rows(&format!("| tstats count where {} by _time span={span}s | eval t=_time", filter(index, e, l, sts, Some(cut))?))?;
        Ok(r.iter().map(|r| (num(r, "t") as i64, int(r, "count"))).collect())
    }, e, l, HOUR, (most, wide), &mut out)?;
    Ok(out)
}

type Count<'a> = &'a mut dyn FnMut(i64, i64, i64) -> Res<Vec<(i64, i64)>>;

fn split(count: Count, e: i64, l: i64, span: i64, (most, wide): (i64, i64), out: &mut Vec<Slot>) -> Res<()> {
    let mut rows = count(e, l, span)?;
    rows.sort();
    let mut open = false; // 바로 앞 구간에 이어 붙일 수 있는지
    for (t, c) in rows {
        let (s, f) = (t.max(e), (t + span).min(l));
        if c > most && span > 1 {
            open = false;
            split(count, s, f, if span == HOUR { 60 } else { 1 }, (most, wide), out)?;
            continue;
        }
        match out.last_mut().filter(|x| open && x.count + c <= most && f - x.e <= wide) {
            Some(x) => { x.l = f; x.count += c }
            None => out.push(Slot { e: s, l: f, count: c }),
        }
        open = true;
    }
    Ok(())
}

fn count_b(b: &Splunk, s: &Spec, e: i64, l: i64) -> Res<i64> {
    Ok(one(&b.rows(&format!("| tstats count where {}", filter(&s.dest, e, l, &s.sourcetypes, None)?))?))
}

/// want 가운데 B에 있는 것과 그 건수. 같은 시각대에 다른 작업이 옮긴 것이 많을 수 있어 want만 담는다.
fn ids_b(b: &Splunk, s: &Spec, e: i64, l: i64, want: &HashSet<String>) -> Res<Ids> {
    let mut out = Ids::new();
    b.search(&format!("| tstats count where {} rep_src={} by rep_id", filter(&s.dest, e, l, &s.sourcetypes, None)?, q(&s.index)), None, &mut |r| {
        let id = text(&r, "rep_id");
        if want.contains(id) {
            out.insert(id.into(), int(&r, "count"));
        }
        Ok(())
    })?;
    Ok(out)
}

/// sourcetype마다 5건을 B의 시험 인덱스로 보내 양쪽 검색 결과를 비교한다.
#[allow(clippy::too_many_arguments)]
pub fn preview(c: &Conn, index: &str, e: i64, l: i64, plan: &Plan, opt: &Opt, test: &str, cut: Cut) -> Res<Value> {
    if c.b.rows(&format!("| eventcount summarize=false index={}", q(check_index(test)?)))?.is_empty() {
        return fail(format!("B에 시험 인덱스 {test}가 없습니다"));
    }
    let tag = format!("preview-{}", crate::random_hex(5));
    let opt = Opt { track: true, ..opt.clone() };
    let (mut src, mut body) = (IndexMap::new(), Vec::new());
    for st in plan.keys() {
        let w = filter(index, e, l, std::slice::from_ref(st), Some(cut))?;
        for ev in c.a.rows(&format!("search {w} | head 5 | eval rep_t=_time | fields *, _raw, rep_t, _sourcetype"))? {
            if let Some(m) = scan::envelope(&ev, plan, &opt, test, index, &tag)? {
                body.push(m.event.to_string());
                src.insert(m.id.unwrap_or_default(), ev);
            }
        }
    }
    if src.is_empty() {
        return fail("보낼 표본이 없습니다");
    }
    c.hec(0)?.send(body.join("\n").as_bytes()).map_err(|e| Fail::Splunk(e.to_string()))?;
    let mut got: HashMap<String, Row> = HashMap::new();
    for _ in 0..40 {
        got = c.b.rows(&format!("search index={} rep_job::{tag} | eval rep_t=_time | fields *, _raw, rep_t", q(test)))?
            .into_iter().filter(|r| !text(r, "rep_id").is_empty()).map(|r| (text(&r, "rep_id").to_string(), r)).collect();
        if got.len() >= src.len() {
            break;
        }
        thread::sleep(Duration::from_millis(1500));
    }
    #[derive(Default)]
    struct Out { sent: i64, found: i64, same: i64, bare: bool, diffs: IndexMap<String, Value> }
    let mut out: IndexMap<String, Out> = IndexMap::new();
    for (id, ev) in &src {
        let o = out.entry(scan::source_type(ev).to_string()).or_default();
        o.sent += 1;
        let Some(r) = got.get(id) else { continue };
        o.found += 1;
        if text(r, "sourcetype") == scan::RECEIVER || r.contains_key("rep_st") {
            o.bare = true;
        }
        let mut ok = true;
        for f in ev.keys().chain(r.keys()).collect::<BTreeSet<_>>() {
            if (f.starts_with('_') && f != "_raw") || scan::TRACK[..3].contains(&f.as_str()) || ["index", "splunk_server", "splunk_server_group"].contains(&f.as_str()) {
                continue;
            }
            if ev.get(f) != r.get(f) {
                ok = false;
                if o.diffs.len() < 40 {
                    o.diffs.entry(f.clone()).or_insert_with(|| json!([ev.get(f), r.get(f)]));
                }
            }
        }
        o.same += ok as i64;
    }
    let res: Vec<Value> = out.into_iter().map(|(st, o)| json!({"sourcetype": st, "sent": o.sent, "found": o.found, "same": o.same,
        "diffs": o.diffs, "receiver_missing": o.bare})).collect();
    Ok(json!({"tag": tag, "results": res}))
}

#[derive(Clone)]
struct Slice {
    n: i64,
    e: i64,
    l: i64,
    expected: i64,
    state: String,
    baseline: Option<i64>,
    total: i64,
    acked: i64,
    inflight: i64,
    sent: i64,
    skipped: i64,
    sent_at: f64,
}

impl Slice {
    fn from(r: &Row) -> Slice {
        let g = |k| int(r, k);
        Slice { n: g("n"), e: g("e"), l: g("l"), expected: g("expected"), state: text(r, "state").into(),
            baseline: r.get("baseline").and_then(Value::as_i64), total: g("total"), acked: g("acked"), inflight: g("inflight"),
            sent: g("sent"), skipped: g("skipped"), sent_at: num(r, "sent_at") }
    }
}

/// spool 한 줄: rep_id \t 원문 크기 \t HEC JSON
fn spool_ids(path: &Path, most: usize) -> Res<HashSet<String>> {
    let mut out = HashSet::new();
    for line in BufReader::new(File::open(path)?).split(b'\n').take(most) {
        out.insert(String::from_utf8_lossy(line?.split(|b| *b == b'\t').next().unwrap_or(b"")).into_owned());
    }
    Ok(out)
}

struct Stop {
    on: Mutex<bool>,
    bell: Condvar,
}

pub struct Runner {
    s: Arc<Store>,
    c: Arc<Conn>,
    jid: String,
    spec: Spec,
    plan: Plan,
    opt: Opt,
    stop: Stop,
    why: Mutex<String>,
    fails: AtomicI64,
    held: Mutex<HashSet<i64>>,
    tries: Mutex<HashMap<i64, (i64, i64)>>,
    busy: AtomicI64,
    next_at: Mutex<f64>,
    alive: AtomicBool,
}

/// 정상 종료든 패닉이든 끝날 때 한 번 실행한다.
struct Finally<F: FnMut()>(F);

impl<F: FnMut()> Drop for Finally<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}

impl Runner {
    pub fn new(s: Arc<Store>, c: Arc<Conn>, jid: &str) -> Res<Arc<Runner>> {
        let j = s.job(jid)?;
        if j.spec.conn != c.key {
            return fail(format!("이 작업은 다른 접속으로 만들었습니다: {}", j.spec.conn));
        }
        Ok(Arc::new(Runner { s, c, jid: jid.into(), opt: j.spec.options.clone(), spec: j.spec, plan: j.plan,
            stop: Stop { on: Mutex::new(false), bell: Condvar::new() }, why: Mutex::new("사용자가 멈췄습니다".into()), fails: AtomicI64::new(0),
            held: Mutex::default(), tries: Mutex::default(), busy: AtomicI64::new(0), next_at: Mutex::new(0.0), alive: AtomicBool::new(false) }))
    }

    pub fn alive(&self) -> bool {
        self.alive.load(SeqCst)
    }

    pub fn start(self: &Arc<Self>) -> Res<()> {
        self.s.exec("UPDATE jobs SET status='running', note='' WHERE id=?", [&self.jid])?;
        self.alive.store(true, SeqCst);
        let me = self.clone();
        thread::spawn(move || {
            let _end = Finally(|| me.alive.store(false, SeqCst));
            if let Err(e) = me.main() {
                let _ = me.s.exec("UPDATE jobs SET status='attention', note=? WHERE id=?", params![e.to_string(), me.jid]);
            }
        });
        Ok(())
    }

    pub fn pause(&self, why: &str) {
        *lock(&self.why) = why.into();
        *lock(&self.stop.on) = true;
        self.stop.bell.notify_all();
    }

    fn stopped(&self) -> bool {
        *lock(&self.stop.on)
    }

    fn wait(&self, sec: f64) -> Res<()> {
        let g = lock(&self.stop.on);
        let (g, _) = self.stop.bell.wait_timeout_while(g, Duration::from_secs_f64(sec.max(0.0)), |on| !*on).unwrap_or_else(|e| e.into_inner());
        if *g { Err(Fail::Paused) } else { Ok(()) }
    }

    fn main(self: &Arc<Self>) -> Res<()> {
        self.s.exec("UPDATE slices SET state='pending' WHERE job=? AND state='reading'", [&self.jid])?;
        let n = self.opt.workers.clamp(1, 8);
        self.busy.store(n, SeqCst);
        let mut ts = Vec::new();
        for i in 0..n {
            let me = self.clone();
            ts.push(thread::spawn(move || {
                let _end = Finally(|| { me.busy.fetch_sub(1, SeqCst); });
                me.worker(i as usize)
            }));
        }
        let me = self.clone();
        ts.push(thread::spawn(move || me.verifier()));
        let mut broken = None;
        for t in ts {
            match t.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => broken = Some(e.to_string()),
                Err(_) => broken = Some("내부 오류로 작업자가 멈췄습니다".into()),
            }
        }
        let left = one(&self.s.rows("SELECT COUNT(*) count FROM slices WHERE job=? AND state!='done'", [&self.jid])?);
        let (st, note) = if let Some(e) = broken {
            ("attention", e)
        } else if self.stopped() {
            ("paused", lock(&self.why).clone())
        } else if left > 0 {
            ("attention", format!("확인이 필요한 구간이 {left}개 있습니다"))
        } else {
            match self.more_in_a() {
                Ok(m) if m > 0 => ("attention", format!("A의 이 기간에 작업보다 {m}건이 더 있습니다. 같은 조건으로 새 작업을 만들면 빠진 것만 옮깁니다")),
                Ok(_) => ("done", String::new()),
                Err(e) => ("attention", format!("모든 구간은 옮겼지만 A 전체 건수를 다시 확인하지 못했습니다: {e}")),
            }
        };
        self.s.exec("UPDATE jobs SET status=?, note=? WHERE id=?", params![st, note, self.jid])
    }

    fn state(&self, n: i64, st: &str, note: &str) -> Res<()> {
        self.s.exec("UPDATE slices SET state=?, note=? WHERE job=? AND n=?", params![st, note, self.jid, n])
    }

    fn take(&self) -> Res<Option<Slice>> {
        let mut held = lock(&self.held);
        for r in self.s.rows("SELECT * FROM slices WHERE job=? AND state IN('pending','sending','unsure') ORDER BY n", [&self.jid])? {
            if held.insert(int(&r, "n")) {
                return Ok(Some(Slice::from(&r)));
            }
        }
        Ok(None)
    }

    fn worker(&self, i: usize) -> Res<()> {
        let mut hec = self.c.hec(i)?;
        while !self.stopped() {
            let Some(x) = self.take()? else { return Ok(()) };
            let n = x.n;
            match self.slice(x, &mut hec) {
                Ok(()) => self.fails.store(0, SeqCst),
                Err(Fail::Paused) => return Ok(()),
                Err(Fail::Uncertain(e)) => {
                    self.state(n, "unsure", &e)?;
                    self.failed();
                    let at = self.s.rows("SELECT acked FROM slices WHERE job=? AND n=?", params![self.jid, n])?.first().map_or(0, |r| int(r, "acked"));
                    let mut tries = lock(&self.tries);
                    let (was, times) = tries.get(&n).copied().unwrap_or((-1, 0));
                    let times = if at > was { 1 } else { times + 1 }; // 진전이 있었으면 다시 센다
                    tries.insert(n, (at.max(was), times));
                    if times < 3 { // B를 확인한 뒤 빠진 것만 이어 보낸다
                        lock(&self.held).remove(&n);
                    }
                }
                Err(e) => { // 한 구간의 실패로 작업 전체가 죽지 않게 한다
                    self.state(n, "failed", &e.to_string())?;
                    self.failed();
                }
            }
        }
        Ok(())
    }

    fn failed(&self) {
        if self.fails.fetch_add(1, SeqCst) + 1 >= 5 {
            self.pause("구간 5개가 연달아 실패해 자동으로 멈췄습니다");
        }
    }

    // ---- 구간 하나 ----
    fn slice(&self, mut x: Slice, hec: &mut Hec) -> Res<()> {
        let path = self.s.spool(&self.jid, x.n);
        let mut start = x.acked;
        if x.state == "pending" || !path.exists() {
            let fresh = x.state == "pending";
            if !fresh && !self.opt.track {
                return fail("보낸 기록 파일이 없고 추적 필드도 없어 이어 보낼 수 없습니다");
            }
            self.state(x.n, "reading", "")?;
            if let Err(e) = self.read(&mut x, &path) {
                let _ = fs::remove_file(&path); // 반쯤 쓴 파일을 다음에 완전한 것으로 믿지 않게 한다
                return Err(e);
            }
            if !fresh {
                x.state = "unsure".into();
            }
            start = 0;
        }
        if x.state == "unsure" || x.inflight > 0 {
            self.state(x.n, "unsure", "B에 어디까지 저장됐는지 확인 중")?;
            let have = self.settle(&x, &path)?;
            start = if self.opt.track { 0 } else { offset(&mut x, have)? };
        }
        let mut skip = Ids::new();
        if self.opt.track {
            skip = ids_b(&self.c.b, &self.spec, x.e, x.l, &spool_ids(&path, usize::MAX)?)?;
            self.b_whole()?;
        }
        self.send(&x, &path, start, &skip, hec)
    }

    fn read(&self, x: &mut Slice, path: &Path) -> Res<()> {
        let base = match x.baseline {
            Some(b) => b,
            None => {
                let b = count_b(&self.c.b, &self.spec, x.e, x.l)?;
                self.b_whole()?;
                b
            }
        };
        let mut err = String::new();
        for attempt in 0..3 {
            if attempt > 0 {
                self.wait(5.0 * attempt as f64)?;
            }
            match self.read_once(x, path) {
                Ok((want, got, blank, bytes)) if got == want => {
                    (x.baseline, x.total, x.expected) = (Some(base), got - blank, want);
                    return self.s.exec("UPDATE slices SET baseline=?, total=?, blank=?, bytes=?, expected=? WHERE job=? AND n=?",
                        params![base, x.total, blank, bytes, want, self.jid, x.n]);
                }
                Ok((want, got, ..)) => err = format!("A 건수 {want}건 중 {got}건만 읽힘"),
                Err(Fail::Splunk(e)) => err = e,
                Err(e) => return Err(e),
            }
        }
        fail(format!("읽기 실패(보내지 않음): {err}"))
    }

    fn read_once(&self, x: &Slice, path: &Path) -> Res<(i64, i64, i64, i64)> {
        let s = &self.spec;
        let want = one(&self.c.a.rows(&format!("| tstats count where {}", filter(&s.index, x.e, x.l, &s.sourcetypes, Some(s.cut()))?))?);
        if want < x.expected {
            return fail(format!("작업을 만들 때 {}건이던 구간이 지금은 {want}건입니다. A의 인덱서가 모두 켜져 있는지 확인하세요", x.expected));
        }
        let (mut got, mut blank, mut bytes) = (0, 0, 0);
        let mut o = OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = BufWriter::new(o.open(path)?);
        self.c.a.search(&scan::export_spl(&s.index, x.e, x.l, &self.plan, s.cut(), "")?, None, &mut |ev| {
            if self.stopped() {
                self.state(x.n, "pending", "")?;
                return Err(Fail::Paused);
            }
            got += 1;
            match scan::envelope(&ev, &self.plan, &self.opt, &s.dest, &s.index, &self.jid)? {
                None => blank += 1,
                Some(m) => {
                    writeln!(f, "{}\t{}\t{}", m.id.as_deref().unwrap_or("-"), m.raw, m.event)?;
                    bytes += m.raw as i64;
                }
            }
            Ok(())
        })?;
        f.flush()?;
        Ok((want, got, blank, bytes))
    }

    /// B의 인덱서가 빠진 상태의 건수로 판단하면 이미 있는 이벤트를 다시 보내게 된다.
    fn b_whole(&self) -> Res<()> {
        let gone = scan::missing(&scan::servers(&self.c.b, &self.spec.dest)?, &self.spec.servers_b);
        if !gone.is_empty() {
            return fail(format!("B의 인덱서가 검색에서 빠져 있습니다: {}. 복구된 뒤 다시 하세요", gone.join(", ")));
        }
        Ok(())
    }

    /// 작업을 만들 때 일부 인덱서가 빠져 적게 세었는지 끝에서 다시 확인한다.
    fn more_in_a(&self) -> Res<i64> {
        let s = &self.spec;
        let n = one(&self.c.a.rows(&format!("| tstats count where {}", filter(&s.index, s.e, s.l, &s.sourcetypes, Some(s.cut()))?))?);
        Ok(n - one(&self.s.rows("SELECT SUM(expected) count FROM slices WHERE job=?", [&self.jid])?))
    }

    /// B의 건수가 settle초 동안 그대로이고, B가 받았다고 답한 이벤트가 모두 검색될 때까지 기다린다.
    /// 색인이 밀려 있을 때 판단하면 곧 나타날 이벤트를 다시 보내 중복이 생긴다.
    /// 받았다던 이벤트가 verify_timeout이 지나도 없으면 인덱서와 함께 사라진 것으로 보고 넘어간다.
    fn settle(&self, x: &Slice, path: &Path) -> Res<i64> {
        let (settle, patience, begin) = (self.opt.settle as f64, self.opt.verify_timeout as f64, now());
        let (mut last, mut since) = (None, begin);
        while now() < begin + patience + (settle * 5.0).max(600.0) {
            let c = count_b(&self.c.b, &self.spec, x.e, x.l)?;
            if last != Some(c) {
                (last, since) = (Some(c), now());
            } else if now() - since >= settle {
                self.b_whole()?;
                let late = self.unseen(x, path, c)?;
                if late == 0 || now() - begin > patience {
                    return Ok(c);
                }
                self.state(x.n, "unsure", &format!("B가 받았다고 답한 {late}건이 아직 검색되지 않아 기다리는 중"))?;
            }
            self.wait((settle / 3.0).clamp(1.0, 5.0))?;
        }
        fail("B의 이 구간 건수가 계속 바뀌어 확인할 수 없습니다(다른 수집이 있는지 확인)")
    }

    /// B가 받았다고 답했지만 아직 검색되지 않는 이벤트 수.
    fn unseen(&self, x: &Slice, path: &Path, count: i64) -> Res<i64> {
        if x.acked == 0 {
            return Ok(0);
        }
        if !self.opt.track {
            return Ok((x.acked - (count - x.baseline.unwrap_or(0))).max(0));
        }
        let want = spool_ids(path, x.acked as usize)?;
        let have = ids_b(&self.c.b, &self.spec, x.e, x.l, &want)?;
        Ok(want.iter().filter(|i| !have.contains_key(*i)).count() as i64)
    }

    fn send(&self, x: &Slice, path: &Path, start: i64, skip: &Ids, hec: &mut Hec) -> Res<()> {
        self.s.exec("UPDATE slices SET state='sending', acked=?, inflight=0, note='' WHERE job=? AND n=?", params![start, self.jid, x.n])?;
        let (sent0, mut skipped) = if start == 0 { (0, 0) } else { (x.sent, x.skipped) };
        let (mut pos, mut done, mut sent) = (0, start, 0);
        let (mut batch, mut count, mut raw) = (Vec::with_capacity(BATCH_BYTES * 2), 0usize, 0i64);
        let mut flush = |batch: &mut Vec<u8>, count: &mut usize, raw: &mut i64, pos: i64, skipped: i64| -> Res<()> {
            if *count > 0 {
                self.throttle(*raw)?;
                // 보내기 전에 적어 둬야 도중에 죽어도 어디까지 불확실한지 안다
                self.s.exec("UPDATE slices SET inflight=? WHERE job=? AND n=?", params![pos - done, self.jid, x.n])?;
                hec.send(batch)?;
                sent += *count as i64;
                self.usage(*raw)?;
            }
            self.s.exec("UPDATE slices SET acked=?, inflight=0, sent=?, skipped=? WHERE job=? AND n=?",
                params![pos, sent0 + sent, skipped, self.jid, x.n])?;
            done = pos;
            batch.clear();
            (*count, *raw) = (0, 0);
            Ok(())
        };
        for line in BufReader::with_capacity(256 * 1024, File::open(path)?).split(b'\n') {
            let line = line?;
            pos += 1;
            if pos <= start {
                continue;
            }
            let mut p = line.splitn(3, |b| *b == b'\t');
            let (Some(id), Some(size), Some(body)) = (p.next(), p.next(), p.next()) else { return fail("보낸 기록 파일이 손상되었습니다") };
            if !skip.is_empty() && std::str::from_utf8(id).is_ok_and(|i| skip.contains_key(i)) {
                skipped += 1;
                continue;
            }
            if count > 0 {
                batch.push(b'\n');
            }
            batch.extend_from_slice(body);
            count += 1;
            raw += std::str::from_utf8(size).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            if count >= BATCH_EVENTS || batch.len() >= BATCH_BYTES {
                flush(&mut batch, &mut count, &mut raw, pos, skipped)?;
                if self.stopped() {
                    return Err(Fail::Paused);
                }
            }
        }
        flush(&mut batch, &mut count, &mut raw, pos, skipped)?;
        self.s.exec("UPDATE slices SET state='sent', sent_at=? WHERE job=? AND n=?", params![now(), self.jid, x.n])
    }

    fn throttle(&self, size: i64) -> Res<()> {
        let cap = self.opt.gb_per_day * 1e9;
        if cap > 0.0 {
            loop {
                let used = self.used()?;
                if used == 0 || (used + size) as f64 <= cap {
                    break;
                }
                self.s.exec("UPDATE jobs SET note='하루 한도에 도달해 자정까지 기다립니다' WHERE id=?", [&self.jid])?;
                self.wait(30.0)?;
            }
            self.s.exec("UPDATE jobs SET note='' WHERE id=? AND status='running'", [&self.jid])?;
        }
        let rate = self.opt.mb_per_sec * 1e6;
        if rate > 0.0 {
            let pause = {
                let mut next = lock(&self.next_at);
                let at = next.max(now());
                *next = at + size as f64 / rate;
                at - now()
            };
            self.wait(pause)?;
        }
        Ok(())
    }

    fn used(&self) -> Res<i64> {
        Ok(one(&self.s.rows("SELECT bytes count FROM usage WHERE day=? AND dest=?", params![today(), self.c.b.url])?))
    }

    fn usage(&self, size: i64) -> Res<()> {
        self.s.exec("INSERT INTO usage VALUES(?,?,?) ON CONFLICT(day,dest) DO UPDATE SET bytes=bytes+excluded.bytes", params![today(), self.c.b.url, size])
    }

    // ---- 검증 ----
    fn verifier(&self) -> Res<()> {
        let mut tried: HashMap<i64, f64> = HashMap::new();
        while !self.stopped() {
            let idle = self.busy.load(SeqCst) <= 0; // 목록보다 먼저 읽어야 마지막 구간을 놓치지 않는다
            let rows = self.s.rows("SELECT * FROM slices WHERE job=? AND state='sent' ORDER BY n", [&self.jid])?;
            if rows.is_empty() && idle {
                return Ok(());
            }
            for x in rows.iter().map(Slice::from) {
                if self.stopped() {
                    return Ok(());
                }
                if now() < tried.get(&x.n).copied().unwrap_or(0.0) {
                    continue;
                }
                match self.verify(&x) {
                    Ok(()) => {}
                    Err(Fail::Paused) => return Ok(()),
                    Err(e) => {
                        let late = now() - x.sent_at > self.opt.verify_timeout as f64;
                        self.state(x.n, if late { "mismatch" } else { "sent" }, &format!("검증 재시도: {e}"))?;
                    }
                }
                tried.insert(x.n, now() + 3.0);
            }
            if self.wait(1.0).is_err() {
                break;
            }
        }
        Ok(())
    }

    fn verify(&self, x: &Slice) -> Res<()> {
        let path = self.s.spool(&self.jid, x.n);
        let mut late = now() - x.sent_at > self.opt.verify_timeout as f64;
        let (mut found, mut dup, mut ok);
        if self.opt.track {
            // 같은 시각대에 다른 작업이 옮긴 이벤트가 있을 수 있어 이 작업이 보낸 것을 따로 센다
            let w = filter(&self.spec.dest, x.e, x.l, &self.spec.sourcetypes, None)?;
            let count = |more: &str| -> Res<(i64, i64)> {
                let r = self.c.b.rows(&format!("| tstats count where {w} rep_src={}{more} by rep_id | stats count as u sum(count) as c", q(&self.spec.index)))?;
                Ok(r.first().map_or((0, 0), |r| (int(r, "u"), int(r, "c") - int(r, "u"))))
            };
            let mine = || count(&format!(" rep_job={}", q(&self.jid)));
            let all = count("")?;
            (found, dup, ok) = (all.0.min(x.total), 0, false);
            if !path.exists() { // 다시 확인: 완료할 때 적어 둔 다른 작업의 몫(skipped)에 지금 보이는 이 작업의 몫을 더한다
                if x.sent + x.skipped == x.total { // 0.2.0이 이어서 보낸 구간은 기록이 맞지 않을 수 있어 전체로만 본다
                    found = found.min(mine()?.0 + x.skipped);
                }
                (dup, ok) = (all.1, found == x.total);
            } else if found == x.total || late {
                let want = spool_ids(&path, usize::MAX)?;
                let have = ids_b(&self.c.b, &self.spec, x.e, x.l, &want)?;
                found = have.len() as i64;
                dup = have.values().sum::<i64>() - found;
                ok = found == x.total;
                if ok { // 이어 보낸 구간은 보내면서 센 값에 자기 것이 섞이므로 B에 있는 것으로 고쳐 적는다
                    let n = mine()?.0.min(x.total);
                    self.s.exec("UPDATE slices SET sent=?, skipped=? WHERE job=? AND n=?", params![n, x.total - n, self.jid, x.n])?;
                }
            }
        } else {
            found = count_b(&self.c.b, &self.spec, x.e, x.l)? - x.baseline.unwrap_or(0);
            dup = 0;
            ok = found == x.total;
            if found > x.total {
                (dup, late) = (found - x.total, true);
            }
        }
        let put = |st: &str, note: String| self.s.exec("UPDATE slices SET state=?, found=?, dup=?, note=? WHERE job=? AND n=?",
            params![st, found, dup, note, self.jid, x.n]);
        if ok && dup == 0 {
            put("done", String::new())?;
            if path.exists() {
                fs::remove_file(&path)?;
            }
        } else if ok || late {
            put("mismatch", if dup > 0 { format!("중복 {dup}건") } else { format!("B에서 {}건이 보이지 않음", x.total - found) })?;
        } else {
            self.s.exec("UPDATE slices SET found=?, dup=? WHERE job=? AND n=?", params![found, dup, self.jid, x.n])?;
        }
        Ok(())
    }
}

fn offset(x: &mut Slice, have: i64) -> Res<i64> {
    let delta = have - x.baseline.unwrap_or(0);
    if delta == x.acked {
        return Ok(x.acked);
    }
    if delta == x.acked + x.inflight {
        x.sent += x.inflight; // 응답만 못 받았고 저장은 됐다
        return Ok(x.acked + x.inflight);
    }
    fail(format!("B에 늘어난 건수({delta})가 보낸 기록({} 또는 {})과 맞지 않아 다시 보내지 않았습니다", x.acked, x.acked + x.inflight))
}

fn today() -> String {
    jiff::Zoned::now().strftime("%Y-%m-%d").to_string()
}

/// 문제 구간을 다음 실행에서 다시 처리하게 한다.
pub fn retry(s: &Store, jid: &str) -> Res<()> {
    let track = s.job(jid)?.spec.options.track;
    s.exec("UPDATE slices SET state='pending' WHERE job=? AND state='failed' AND acked=0 AND inflight=0", [jid])?;
    s.exec("UPDATE slices SET state='unsure' WHERE job=? AND state='failed'", [jid])?;
    if track { // 중복은 다시 보내도 줄지 않으므로 다시 확인만 한다
        s.exec("UPDATE slices SET state='unsure' WHERE job=? AND state='mismatch' AND dup=0", [jid])?;
    }
    s.exec("UPDATE slices SET state='sent', sent_at=? WHERE job=? AND state='mismatch'", params![now(), jid])
}

pub fn recheck(s: &Store, jid: &str) -> Res<()> {
    s.exec("UPDATE slices SET state='sent', sent_at=? WHERE job=? AND state IN('done','mismatch')", params![now(), jid])
}

/// 작업 기간 전체에서 필드별 이벤트 수를 인덱스 기준으로 비교한다.
pub fn verify_fields(c: &Conn, j: &Job) -> Res<Vec<Value>> {
    let (s, mut out) = (&j.spec, Vec::new());
    for (st, p) in &j.plan {
        let mut fs = vec!["host".to_string(), "source".to_string()];
        let names: BTreeSet<&String> = p.fields.keys().collect();
        fs.extend(names.into_iter().cloned());
        let st1 = std::slice::from_ref(st);
        let a = scan::count_fields(&c.a, &fs, &filter(&s.index, s.e, s.l, st1, Some(s.cut()))?)?;
        let mut tail = if s.options.track { format!(" rep_src={}", q(&s.index)) } else { String::new() };
        if s.options.track && s.ifrom > 0 { // 같은 시각대에 다른 달에 색인된 것이 이미 와 있을 수 있다
            tail += &format!(" rep_job={}", q(&j.id));
        }
        let b = scan::count_fields(&c.b, &fs, &(filter(&s.dest, s.e, s.l, st1, None)? + &tail))?;
        for (f, (a, b)) in fs.iter().zip(a.into_iter().zip(b)) {
            out.push(json!({"sourcetype": st, "field": f, "a": a, "b": b}));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_follow_the_limit() {
        // 0시 5건, 1시 5건, 2시 25건(0분 10건, 1분 15건 → 초 단위)
        let mut ask = |e: i64, _l: i64, span: i64| Ok(match (e, span) {
            (_, HOUR) => vec![(3600, 5), (0, 5), (7200, 25)],
            (7200, 60) => vec![(7200, 10), (7260, 15)],
            _ => vec![(7260, 8), (7261, 7)],
        });
        let mut out = Vec::new();
        split(&mut ask, 0, 10800, HOUR, (10, 24 * HOUR), &mut out).unwrap();
        let v: Vec<_> = out.iter().map(|s| (s.e, s.l, s.count)).collect();
        assert_eq!(v, [(0, 7200, 10), (7200, 7260, 10), (7260, 7261, 8), (7261, 7262, 7)]);
    }

    #[test]
    fn sparse_events_share_a_slice() {
        // 하루 간격으로 1건씩 60일
        let mut ask = |_: i64, _: i64, _: i64| Ok((0..60).map(|d| (d * 24 * HOUR, 1)).collect());
        let mut n = |wide| {
            let mut out = Vec::new();
            split(&mut ask, 0, 60 * 24 * HOUR, HOUR, (10_000, wide), &mut out).unwrap();
            assert_eq!(out.iter().map(|x| x.count).sum::<i64>(), 60);
            out.len()
        };
        assert_eq!((n(24 * HOUR), n(30 * 24 * HOUR)), (60, 2));
    }

    #[test]
    fn offset_needs_a_match() {
        let mut x = Slice { n: 0, e: 0, l: 1, expected: 9, state: "unsure".into(), baseline: Some(100), total: 9, acked: 4, inflight: 2, sent: 4, skipped: 0, sent_at: 0.0 };
        assert_eq!(offset(&mut x, 104).ok(), Some(4));
        assert_eq!((offset(&mut x, 106).ok(), x.sent), (Some(6), 6));
        assert!(offset(&mut x, 105).is_err());
    }
}
