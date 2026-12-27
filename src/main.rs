//! Splunk A→B 복제기: 127.0.0.1에서만 열리는 웹 화면과 API.
mod engine;
mod http;
mod receiver;
mod scan;
mod splunk;

use engine::{Conn, Runner, Spec, Store};
use indexmap::IndexMap;
use scan::Plan;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, fmt, fs, process, thread};

pub type Row = serde_json::Map<String, Value>;
pub type Res<T> = Result<T, Fail>;

#[derive(Debug)]
pub enum Fail {
    /// 원인이 분명한 실패(서버가 거절했거나 아직 보내지 않음)
    Splunk(String),
    /// 보냈는데 B가 받았는지 알 수 없는 실패(응답 전에 끊김 등)
    Uncertain(String),
    Paused,
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Fail::Splunk(s) | Fail::Uncertain(s) => f.write_str(s),
            Fail::Paused => f.write_str("멈췄습니다"),
        }
    }
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Fail {
        Fail::Splunk(format!("파일 오류: {e}"))
    }
}

impl From<rusqlite::Error> for Fail {
    fn from(e: rusqlite::Error) -> Fail {
        Fail::Splunk(format!("작업 기록 오류: {e}"))
    }
}

pub fn fail<T>(m: impl Into<String>) -> Res<T> {
    Err(Fail::Splunk(m.into()))
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("운영체제 난수");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Opt {
    pub receiver: bool,
    pub track: bool,
    pub fill_date: bool,
    pub tz: String,
    pub workers: i64,
    pub max_events: i64,
    pub mb_per_sec: f64,
    pub gb_per_day: f64,
    /// B의 건수가 이만큼(초) 그대로여야 이어 보낼지 판단한다
    pub settle: i64,
    pub verify_timeout: i64,
}

impl Default for Opt {
    fn default() -> Opt {
        Opt { receiver: true, track: true, fill_date: false, tz: "Asia/Seoul".into(), workers: 2, max_events: 100_000,
            mb_per_sec: 0.0, gb_per_day: 0.0, settle: 60, verify_timeout: 600 }
    }
}

fn options(d: &Value) -> Res<Opt> {
    let mut o: Opt = match &d["options"] {
        Value::Null => Opt::default(),
        v => serde_json::from_value(v.clone()).map_err(|e| Fail::Splunk(format!("옵션이 올바르지 않습니다: {e}")))?,
    };
    scan::zone(&o.tz)?;
    o.workers = o.workers.clamp(1, 8);
    o.max_events = o.max_events.clamp(1000, 1_000_000);
    o.settle = o.settle.clamp(1, 3600);
    o.verify_timeout = o.verify_timeout.clamp(10, 86400);
    o.mb_per_sec = o.mb_per_sec.max(0.0);
    o.gb_per_day = o.gb_per_day.max(0.0);
    Ok(o)
}

#[derive(Clone)]
struct Scan {
    index: String,
    dest: String,
    e: i64,
    l: i64,
    cut: scan::Cut,
    a: Vec<String>,
    b: Vec<String>,
    plan: Plan,
}

#[derive(Default)]
struct Session {
    conn: Option<Arc<Conn>>,
    servers: Value,
    scans: HashMap<String, Scan>,
    /// (조사, sourcetype, 수신 앱) → (통과, 차이 없음)
    passed: HashMap<(String, String, bool), (bool, bool)>,
    runners: HashMap<String, Arc<Runner>>,
}

struct App {
    store: Arc<Store>,
    s: Mutex<Session>,
}

fn st<'a>(d: &'a Value, k: &str) -> Res<&'a str> {
    d[k].as_str().ok_or_else(|| Fail::Splunk(format!("입력이 올바르지 않습니다: {k}")))
}

fn secs(d: &Value, k: &str) -> Res<i64> {
    d[k].as_f64().map(|v| v as i64).ok_or_else(|| Fail::Splunk(format!("입력이 올바르지 않습니다: {k}")))
}

impl App {
    fn need(&self) -> Res<Arc<Conn>> {
        lock(&self.s).conn.clone().ok_or_else(|| Fail::Splunk("먼저 A와 B에 연결하세요".into()))
    }

    fn call(&self, name: &str, d: &Value) -> Option<Res<Value>> {
        Some(match name {
            "connect" => self.connect(d),
            "state" => self.state(),
            "indexes" => self.indexes(),
            "scan" => self.scan(d),
            "peek" => self.peek(d),
            "preview" => self.preview(d),
            "create" => self.create(d),
            "job" => self.job(d),
            "start" => self.launch(d, |_, _| Ok(())),
            "retry" => self.launch(d, engine::retry),
            "recheck" => self.launch(d, engine::recheck),
            "pause" => self.pause(d),
            "fields" => self.fields(d),
            _ => return None,
        })
    }

    fn connect(&self, d: &Value) -> Res<Value> {
        let busy = |s: &Session| s.runners.values().any(|r| r.alive());
        if busy(&lock(&self.s)) {
            return fail("실행 중인 작업을 먼저 멈추세요");
        }
        let c = Conn::new(&d["a"], &d["b"])?;
        let wrap = |r: Res<Value>| match r {
            Ok(v) => json!({"ok": true, "info": v}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        };
        let out = json!({"a": wrap(c.a.info()), "b": wrap(c.b.info()), "hec": wrap(c.check_hec())});
        if ["a", "b", "hec"].iter().all(|k| out[k]["ok"] == true) {
            let mut s = lock(&self.s);
            if busy(&s) {
                return fail("실행 중인 작업을 먼저 멈추세요");
            }
            s.servers = json!({"key": c.key, "a": out["a"]["info"], "b": out["b"]["info"]});
            s.conn = Some(Arc::new(c));
            s.scans.clear();
            s.passed.clear();
        }
        Ok(out)
    }

    fn state(&self) -> Res<Value> {
        let mut jobs = self.store.rows(
            "SELECT j.id, j.created, j.status, j.note, j.spec, COUNT(s.n) slices, SUM(s.state='done') done, \
             SUM(s.expected) expected, SUM(s.sent+s.skipped) handled, SUM(CASE WHEN s.state='done' THEN s.total ELSE 0 END) verified \
             FROM jobs j LEFT JOIN slices s ON s.job=j.id GROUP BY j.id ORDER BY j.created DESC", [])?;
        for j in &mut jobs {
            let v = serde_json::from_str(scan::text(j, "spec")).unwrap_or(Value::Null);
            j.insert("spec".into(), v);
        }
        Ok(json!({"connected": lock(&self.s).servers, "jobs": jobs}))
    }

    fn indexes(&self) -> Res<Value> {
        let c = self.need()?;
        let f = |s: &splunk::Splunk| -> Res<IndexMap<String, i64>> {
            Ok(s.rows("| eventcount summarize=false index=* | stats sum(count) as c by index")?.iter()
                .map(|r| (scan::text(r, "index").into(), scan::int(r, "c"))).collect())
        };
        Ok(json!({"a": f(&c.a)?, "b": f(&c.b)?}))
    }

    fn scan(&self, d: &Value) -> Res<Value> {
        let (c, mut e, mut l) = (self.need()?, secs(d, "e")?, secs(d, "l")?);
        let (index, dest) = (st(d, "index")?, st(d, "dest")?);
        if e >= l {
            return fail("시작 시각이 끝 시각보다 빨라야 합니다");
        }
        let mut cut = scan::Cut { from: 0, to: now() as i64 };
        if d["by"] == "index" { // 색인 시각으로 고르고, 그 이벤트들의 _time 범위를 찾아 구간을 나눈다
            cut = scan::Cut { from: e.max(1), to: l.min(cut.to) };
            (e, l) = scan::time_range(&c.a, index, cut)?.unwrap_or((e, l));
        }
        let (items, warnings) = scan::scan(&c.a, index, e, l, cut)?;
        let status = scan::dest_status(&c.b, dest, e, l, &[])?;
        let (a, b) = (scan::servers(&c.a, index)?, scan::servers(&c.b, dest)?);
        let id = random_hex(6);
        let out = json!({"scan": id, "e": e, "l": l, "sourcetypes": items, "warnings": warnings, "dest": status, "servers": {"a": a, "b": b}});
        let plan = items.into_iter().map(|i| (i.sourcetype.clone(), i)).collect();
        lock(&self.s).scans.insert(id, Scan { index: index.into(), dest: dest.into(), e, l, cut, a, b, plan });
        Ok(out)
    }

    fn pick(&self, d: &Value) -> Res<(Scan, Plan)> {
        let Some(s) = lock(&self.s).scans.get(d["scan"].as_str().unwrap_or("")).cloned() else {
            return fail("조사 결과가 없습니다. 다시 조사하세요");
        };
        let plan: Plan = d["sourcetypes"].as_array().into_iter().flatten().filter_map(Value::as_str)
            .filter_map(|t| s.plan.get(t).map(|p| (t.to_string(), p.clone()))).collect();
        if plan.is_empty() {
            return fail("sourcetype을 하나 이상 고르세요");
        }
        Ok((s, plan))
    }

    fn peek(&self, d: &Value) -> Res<Value> {
        let (s, plan) = self.pick(d)?;
        let e = d["e"].as_f64().map_or(s.e, |v| s.e.max(v as i64));
        let l = d["l"].as_f64().map_or(s.l, |v| s.l.min(v as i64));
        scan::peek(&self.need()?.a, &s.index, e, l, &plan, &options(d)?, &s.dest, s.cut, d["text"].as_str().unwrap_or("").trim())
    }

    fn preview(&self, d: &Value) -> Res<Value> {
        let (s, plan) = self.pick(d)?;
        let opt = options(d)?;
        let r = engine::preview(&*self.need()?, &s.index, s.e, s.l, &plan, &opt, st(d, "test")?, s.cut)?;
        let mut ses = lock(&self.s);
        for o in r["results"].as_array().into_iter().flatten() {
            let ok = o["found"] == o["sent"] && o["receiver_missing"] == false;
            ses.passed.insert((st(d, "scan")?.into(), st(o, "sourcetype")?.into(), opt.receiver), (ok, o["same"] == o["sent"]));
        }
        Ok(r)
    }

    fn create(&self, d: &Value) -> Res<Value> {
        let c = self.need()?;
        let (s, plan) = self.pick(d)?;
        let opt = options(d)?;
        let yes = |k: &str| d[k].as_bool().unwrap_or(false);
        for t in plan.keys() {
            let p = lock(&self.s).passed.get(&(st(d, "scan")?.into(), t.clone(), opt.receiver)).copied();
            match p {
                Some((true, same)) if same || yes("accept_diff") => {}
                Some((true, _)) => return fail(format!("미리보기에서 차이가 난 sourcetype이 있습니다. 확인 표시를 해야 만들 수 있습니다: {t}")),
                _ => return fail(format!("미리보기를 통과하지 못한 sourcetype입니다: {t}")),
            }
        }
        let sts: Vec<String> = plan.keys().cloned().collect();
        let dest = scan::dest_status(&c.b, &s.dest, s.e, s.l, &sts)?;
        if dest["exists"] != true {
            return fail(format!("B에 인덱스 {}가 없습니다", s.dest));
        }
        if dest["existing"] != 0 && !yes("accept_existing") {
            return fail(format!("B의 같은 시각(_time) 범위에 이미 {}건이 있습니다. 확인 표시를 해야 만들 수 있습니다", dest["existing"]));
        }
        let sl = engine::make_slices(&c.a, &s.index, s.e, s.l, &sts, s.cut, opt.max_events)?;
        if sl.is_empty() {
            return fail("옮길 이벤트가 없습니다");
        }
        let (was, is) = (plan.values().map(|p| p.count).sum::<i64>(), sl.iter().map(|x| x.count).sum::<i64>());
        let mut gone = scan::missing(&scan::servers(&c.a, &s.index)?, &s.a);
        gone.extend(scan::missing(&scan::servers(&c.b, &s.dest)?, &s.b));
        if !gone.is_empty() || was != is {
            let who = if gone.is_empty() { String::new() } else { format!(", 빠진 인덱서 {}", gone.join(", ")) };
            return fail(format!("조사 때와 상태가 다릅니다(조사 {was}건, 지금 {is}건{who}). 인덱서가 모두 켜져 있는지 확인하고 다시 조사하세요"));
        }
        let id = format!("{}-{}", jiff::Zoned::now().strftime("%Y%m%d-%H%M%S"), random_hex(2));
        let spec = Spec { index: s.index, dest: s.dest, e: s.e, l: s.l, cutoff: s.cut.to, ifrom: s.cut.from, sourcetypes: sts, options: opt, conn: c.key.clone(), servers_b: s.b };
        self.store.create(&id, &spec, &plan, &sl)?;
        Ok(json!({"id": id, "slices": sl.len()}))
    }

    fn job(&self, d: &Value) -> Res<Value> {
        let j = self.store.job(st(d, "id")?)?;
        let plan: IndexMap<&String, Value> = j.plan.iter().map(|(k, v)| (k, json!({"count": v.count, "avg_bytes": v.avg_bytes}))).collect();
        let slices = self.store.rows("SELECT * FROM slices WHERE job=? ORDER BY n", [&j.id])?;
        Ok(json!({"id": j.id, "created": j.created, "status": j.status, "note": j.note, "spec": j.spec, "plan": plan, "slices": slices}))
    }

    /// 세션을 잠근 채로 확인하고 시작해 두 작업이 함께 돌지 않게 한다.
    fn launch(&self, d: &Value, before: fn(&Store, &str) -> Res<()>) -> Res<Value> {
        let id = st(d, "id")?;
        let mut s = lock(&self.s);
        if s.runners.values().any(|r| r.alive()) {
            return fail("한 번에 한 작업만 실행할 수 있습니다. 실행 중인 작업을 먼저 멈추세요");
        }
        let Some(c) = s.conn.clone() else { return fail("먼저 A와 B에 연결하세요") };
        let make = || Runner::new(self.store.clone(), c.clone(), id);
        make()?; // 다른 접속의 작업이면 상태를 바꾸기 전에 멈춘다
        before(&self.store, id)?;
        let r = make()?;
        r.start()?;
        s.runners.insert(id.into(), r);
        Ok(json!({}))
    }

    fn pause(&self, d: &Value) -> Res<Value> {
        if let Some(r) = lock(&self.s).runners.get(st(d, "id")?) {
            r.pause("사용자가 멈췄습니다");
        }
        Ok(json!({}))
    }

    fn fields(&self, d: &Value) -> Res<Value> {
        let (j, c) = (self.store.job(st(d, "id")?)?, self.need()?);
        if j.spec.conn != c.key {
            return fail("이 작업은 다른 접속으로 만들었습니다");
        }
        Ok(json!({"rows": engine::verify_fields(&c, &j)?}))
    }

    /// 실행 중인 작업을 멈추고, 보내던 묶음의 결과를 받을 때까지 잠시 기다린다.
    fn shutdown(&self) {
        let rs: Vec<_> = lock(&self.s).runners.values().cloned().collect();
        rs.iter().for_each(|r| r.pause("도구를 종료했습니다"));
        for _ in 0..200 {
            if !rs.iter().any(|r| r.alive()) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

// ---- 웹 서버 ----
struct Web {
    app: App,
    token: String,
    hosts: [String; 2],
}

const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'";

fn reply(s: &mut TcpStream, code: u16, kind: &str, extra: &str, body: &[u8]) -> io::Result<()> {
    write!(s, "HTTP/1.1 {code} {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\
        X-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {CSP}\r\n{extra}\r\n",
        if code == 200 { "OK" } else { "Error" }, body.len())?;
    s.write_all(body)?;
    s.flush()
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |x, (a, b)| x | (a ^ b)) == 0
}

impl Web {
    fn handle(&self, mut s: TcpStream) -> io::Result<()> {
        const JSON: &str = "application/json; charset=utf-8";
        s.set_read_timeout(Some(Duration::from_secs(30)))?;
        let mut r = BufReader::new(s.try_clone()?);
        let (first, heads) = http::read_head(&mut r)?;
        let get = |n: &str| heads.iter().find(|(k, _)| k == n).map_or("", |(_, v)| v.as_str());
        let size: u64 = get("content-length").parse().unwrap_or(0);
        let mut body = Vec::new();
        r.take(size.min(1_000_001)).read_to_end(&mut body)?;
        let mut say = |code, m: &str| reply(&mut s, code, JSON, "", json!({"error": m}).to_string().as_bytes());
        let mut p = first.split(' ');
        let (method, path) = (p.next().unwrap_or(""), p.next().unwrap_or(""));
        // 다른 웹사이트가 이 로컬 서버를 부르지 못하게 주소와 토큰을 모두 확인한다
        if !self.hosts.iter().any(|h| h == get("host")) {
            return say(403, "허용되지 않은 주소입니다");
        }
        match (method, path) {
            ("GET", "/") => reply(&mut s, 200, "text/html; charset=utf-8", "", include_str!("../index.html").replace("__TOKEN__", &self.token).as_bytes()),
            ("GET", "/replicator_receiver.tgz") => reply(&mut s, 200, "application/gzip",
                "Content-Disposition: attachment; filename=\"replicator_receiver.tgz\"\r\n", &receiver::build()?),
            ("POST", _) => {
                if !same(get("x-token"), &self.token) {
                    return say(403, "페이지를 새로고침하세요");
                }
                if size > 1_000_000 {
                    return say(400, "요청이 너무 큽니다");
                }
                let d = if body.is_empty() { json!({}) } else {
                    match serde_json::from_slice(&body) {
                        Ok(d) => d,
                        Err(e) => return say(400, &format!("입력이 올바르지 않습니다: {e}")),
                    }
                };
                match path.strip_prefix("/api/").and_then(|n| self.app.call(n, &d)) {
                    None => say(404, "없는 기능입니다"),
                    Some(Err(e)) => say(400, &e.to_string()),
                    Some(Ok(v)) => reply(&mut s, 200, JSON, "", v.to_string().as_bytes()),
                }
            }
            _ => say(404, "없는 주소입니다"),
        }
    }
}

fn browse(url: &str) {
    let mut c = if cfg!(windows) {
        let mut c = process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    } else {
        let mut c = process::Command::new(if cfg!(target_os = "macos") { "open" } else { "xdg-open" });
        c.arg(url);
        c
    };
    let _ = c.stdin(process::Stdio::null()).stdout(process::Stdio::null()).stderr(process::Stdio::null()).spawn();
}

const HELP: &str = "Splunk A→B 데이터 복제기

사용법: splunk-replicator [--port 8765] [--data 폴더] [--no-open]
  --port     화면을 열 포트 (기본 8765)
  --data     작업 기록 폴더 (기본: 실행 파일 옆의 data)
  --no-open  브라우저를 열지 않음
  --receiver 파일  B에 설치할 수신 앱(.tgz)만 저장하고 끝냄(-면 표준 출력)";

fn private_dir(p: &Path) -> io::Result<()> {
    fs::create_dir_all(p)?;
    #[cfg(unix)]
    fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

fn run() -> Result<(), String> {
    let (mut port, mut data, mut open) = (8765u16, None, true);
    let mut args = env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or(format!("{a} 뒤에 값이 필요합니다"));
        match a.as_str() {
            "--port" => port = val()?.parse().map_err(|_| "포트 번호가 올바르지 않습니다")?,
            "--data" => data = Some(PathBuf::from(val()?)),
            "--no-open" => open = false,
            "--receiver" => {
                let (to, app) = (val()?, receiver::build().map_err(|e| e.to_string())?);
                return if to == "-" { io::stdout().write_all(&app) } else { fs::write(&to, app) }.map_err(|e| format!("{to}: {e}"));
            }
            "-h" | "--help" => { println!("{HELP}"); return Ok(()) }
            "-V" | "--version" => { println!("splunk-replicator {}", env!("CARGO_PKG_VERSION")); return Ok(()) }
            _ => return Err(format!("모르는 옵션입니다: {a}\n\n{HELP}")),
        }
    }
    let data = match data {
        Some(d) => d,
        None => env::current_exe().ok().and_then(|p| p.parent().map(|p| p.join("data"))).ok_or("실행 파일의 위치를 알 수 없습니다. --data로 폴더를 정하세요")?,
    };
    private_dir(&data).map_err(|e| format!("작업 기록 폴더를 만들 수 없습니다({}): {e}", data.display()))?;
    // 같은 폴더를 두 번 열면 실행 중인 작업 기록이 꼬인다
    let guard = fs::OpenOptions::new().write(true).create(true).truncate(false).open(data.join("lock")).map_err(|e| format!("잠금 파일을 열 수 없습니다: {e}"))?;
    if guard.try_lock().is_err() {
        let p = fs::read_to_string(data.join("port")).unwrap_or_default();
        let url = format!("http://127.0.0.1:{}/", p.trim());
        if open && p.trim().parse::<u16>().is_ok() {
            browse(&url);
        }
        return Err(format!("이미 실행 중입니다: {url}"));
    }
    let web = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("포트 {port}를 열 수 없습니다: {e}\n--port로 다른 번호를 지정하세요"))?;
    let port = web.local_addr().map_err(|e| e.to_string())?.port();
    let _ = fs::write(data.join("port"), port.to_string());
    let app = App { store: Arc::new(Store::open(&data).map_err(|e| e.to_string())?), s: Mutex::default() };
    let w = Arc::new(Web { app, token: random_hex(24), hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")] });
    let (x, stop) = (w.clone(), Mutex::new(false));
    ctrlc::set_handler(move || {
        if !std::mem::replace(&mut *lock(&stop), true) {
            println!("작업을 멈추고 종료합니다…");
            x.app.shutdown();
        }
        process::exit(0);
    }).map_err(|e| e.to_string())?;
    let url = format!("http://127.0.0.1:{port}/");
    println!("Splunk 복제기: {url}  (끝내기: Ctrl+C)");
    if open {
        browse(&url);
    }
    for s in web.incoming().flatten() {
        let w = w.clone();
        thread::spawn(move || { let _ = w.handle(s); });
    }
    drop(guard);
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        // 윈도우에서 두 번 눌러 열면 창이 바로 닫혀 이유를 볼 수 없다
        if cfg!(windows) && env::args().len() == 1 {
            eprintln!("\nEnter를 누르면 닫힙니다");
            let _ = io::stdin().read_line(&mut String::new());
        }
        process::exit(1);
    }
}
