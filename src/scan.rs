//! 복제 대상 조사: sourcetype, 인덱싱된 필드, B 상태, 이벤트 변환.
use crate::splunk::{check_index, q, Splunk};
use crate::{fail, Fail, Opt, Res, Row};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

pub const RECEIVER: &str = "rep_in";
pub const TRACK: [&str; 4] = ["rep_id", "rep_src", "rep_job", "rep_st"];
/// 봉투로 따로 보내거나 B가 스스로 만드는 것
const BASE: [&str; 10] = ["host", "source", "sourcetype", "index", "splunk_server", "splunk_server_group", "linecount", "punct", "eventtype", "tag"];
const DATE: [&str; 11] = ["date_hour", "date_mday", "date_minute", "date_month", "date_second", "date_wday", "date_year", "date_zone",
    "timestartpos", "timeendpos", "timestamp"];
/// 이보다 많으면 이벤트를 직접 훑지 않는다
const FULL: i64 = 3_000_000;
const SPANS: [i64; 15] = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400, 604800, 2592000];

#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    pub sourcetype: String,
    pub count: i64,
    pub first: f64,
    pub last: f64,
    pub avg_bytes: i64,
    pub fields: IndexMap<String, i64>,
    pub doubled: Vec<String>,
}

pub type Plan = IndexMap<String, Item>;

pub fn int(r: &Row, k: &str) -> i64 {
    num(r, k) as i64
}

pub fn num(r: &Row, k: &str) -> f64 {
    match r.get(k) {
        Some(Value::String(s)) => s.parse().unwrap_or(0.0),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        _ => 0.0,
    }
}

pub fn text<'a>(r: &'a Row, k: &str) -> &'a str {
    r.get(k).and_then(Value::as_str).unwrap_or("")
}

/// 첫 행의 count
pub fn one(rows: &[Row]) -> i64 {
    rows.first().map_or(0, |r| int(r, "count"))
}

/// A에서 읽을 색인 시각(_indextime) 범위. from은 포함, to는 제외. from이 0이면 이벤트 시각만으로 고른 작업이다.
#[derive(Clone, Copy)]
pub struct Cut {
    pub from: i64,
    pub to: i64,
}

/// Splunk는 이보다 큰 latest를 오류 없이 0건으로 답한다.
const FAR: i64 = i32::MAX as i64;

/// 색인 시각으로 고른 이벤트들의 _time 범위. 없으면 None.
pub fn time_range(a: &Splunk, index: &str, cut: Cut) -> Res<Option<(i64, i64)>> {
    let r = a.rows(&format!("| tstats count min(_time) as first max(_time) as last where {}", filter(index, 0, FAR, &[], Some(cut))?))?;
    Ok(r.first().filter(|r| int(r, "count") > 0).map(|r| (num(r, "first").floor() as i64, num(r, "last").floor() as i64 + 1)))
}

pub fn filter(index: &str, e: i64, l: i64, sts: &[String], cut: Option<Cut>) -> Res<String> {
    let mut s = format!("index={} earliest={e} latest={l}", q(check_index(index)?));
    if let Some(c) = cut {
        if c.from > 0 {
            s += &format!(" _index_earliest={}", c.from);
        }
        s += &format!(" _index_latest={}", c.to);
    }
    if !sts.is_empty() {
        s += &format!(" ({})", sts.iter().map(|t| format!("sourcetype={}", q(t))).collect::<Vec<_>>().join(" OR "));
    }
    Ok(s)
}

/// 이 인덱스를 검색에 내주고 있는 인덱서 이름들.
/// 인덱서가 꺼지면 Splunk는 경고 없이 일부 결과만 줄 때가 있어 직접 확인한다.
pub fn servers(s: &Splunk, index: &str) -> Res<Vec<String>> {
    let r = s.rows(&format!("| eventcount summarize=false index={}", q(check_index(index)?)))?;
    Ok(r.iter().map(|r| text(r, "server").to_string()).filter(|s| !s.is_empty()).collect::<BTreeSet<_>>().into_iter().collect())
}

fn usable(f: &str) -> bool {
    !f.is_empty() && !BASE.contains(&f) && !TRACK.contains(&f) && !f.starts_with(['_', ' ']) && !f.starts_with("tag::") && !f.contains(['"', '*'])
}

fn doubled(v: &Value) -> bool {
    v.as_array().is_some_and(|a| a.len() >= 2 && a.len() % 2 == 0 && a[..a.len() / 2] == a[a.len() / 2..])
}

/// tstats count("필드") 여러 개를 한 번에 센다.
pub fn count_fields(s: &Splunk, fields: &[String], w: &str) -> Res<Vec<i64>> {
    let mut out = Vec::new();
    for part in fields.chunks(50) {
        let agg: Vec<_> = part.iter().enumerate().map(|(n, f)| format!("count(\"{f}\") as c{n}")).collect();
        let r = s.rows(&format!("| tstats {} where {w}", agg.join(" ")))?;
        out.extend((0..part.len()).map(|n| r.first().map_or(0, |r| int(r, &format!("c{n}")))));
    }
    Ok(out)
}

/// 기간 안의 sourcetype과 각각의 인덱싱 필드를 찾는다.
pub fn scan(a: &Splunk, index: &str, e: i64, l: i64, cut: Cut) -> Res<(Vec<Item>, Vec<String>)> {
    let cut = Some(cut);
    let mut warns = Vec::new();
    let mut sts = a.rows(&format!("| tstats count min(_time) as first max(_time) as last where {} by sourcetype", filter(index, e, l, &[], cut)?))?;
    let mut walk = BTreeSet::new();
    // walklex로 볼 수 없어 이벤트를 직접 훑을 시간 범위
    let mut look = || -> Res<Option<(i64, i64)>> {
        for r in a.rows_in(&format!("| walklex index={} type=field | stats count by field", q(index)), Some((e, l)))? {
            walk.insert(text(&r, "field").to_string());
        }
        let hot = a.rows(&format!("| dbinspect index={} | search state=hot | stats min(startEpoch) as s max(endEpoch) as e", q(index)))?;
        Ok(match hot.first() {
            Some(h) if h.contains_key("s") => Some((e.max(int(h, "s")), l.min(int(h, "e") + 1))),
            _ if walk.is_empty() => Some((e, l)),
            _ => None,
        })
    };
    let full = match look() {
        Ok(f) => f,
        Err(Fail::Splunk(_)) => Some((e, l)),
        Err(x) => return Err(x),
    };
    if let Some((e, l)) = full.filter(|(e, l)| e < l) {
        let w = filter(index, e, l, &[], cut)?;
        let n = one(&a.rows(&format!("| tstats count where {w}"))?);
        if n > FULL {
            warns.push(format!("walklex로 볼 수 없는 구간의 이벤트가 {n}건이라 표본에서만 필드를 찾았습니다. 드문 필드는 빠질 수 있습니다. \
                                A 계정에 run_walklex 권한을 주거나 기간을 나누세요"));
        } else {
            for r in a.rows(&format!("search {w} | fields * | stats count(*) as *"))? {
                walk.extend(r.into_iter().map(|(k, _)| k));
            }
        }
    }
    sts.sort_by_key(|r| -int(r, "count"));
    let mut out = Vec::new();
    for s in &sts {
        let st = text(s, "sourcetype").to_string();
        let w = filter(index, e, l, std::slice::from_ref(&st), cut)?;
        let ev = a.rows(&format!("search {w} | head 300 | fields *"))?;
        let mut cand: BTreeSet<String> = walk.iter().cloned().chain(DATE.map(String::from)).collect();
        cand.extend(ev.iter().flat_map(|r| r.keys().cloned()));
        let cand: Vec<String> = cand.into_iter().filter(|f| usable(f)).collect();
        let n = count_fields(a, &cand, &w)?;
        let fields: IndexMap<String, i64> = cand.into_iter().zip(n).filter(|(_, c)| *c > 0).collect();
        let dbl = fields.keys().filter(|f| {
            let mut has = ev.iter().filter_map(|r| r.get(*f)).peekable();
            has.peek().is_some() && has.all(doubled)
        }).cloned().collect();
        let size = ev.iter().map(|r| text(r, "_raw").len()).sum::<usize>() as f64 / ev.len().max(1) as f64;
        out.push(Item { sourcetype: st, count: int(s, "count"), first: num(s, "first"), last: num(s, "last"),
            avg_bytes: size.round() as i64, fields, doubled: dbl });
    }
    Ok((out, warns))
}

/// 보낼 이벤트를 최근 것부터 200건, B에 저장될 모습으로 돌려준다. A에서 읽기만 한다.
#[allow(clippy::too_many_arguments)]
pub fn peek(a: &Splunk, index: &str, e: i64, l: i64, plan: &Plan, opt: &Opt, dest: &str, cut: Cut, find: &str) -> Res<Value> {
    let sts: Vec<String> = plan.keys().cloned().collect();
    let span = SPANS.into_iter().find(|s| (l - e) as f64 / *s as f64 <= 80.0).unwrap_or(SPANS[14]);
    let mut line = Vec::new();
    if find.is_empty() {
        let w = filter(index, e, l, &sts, Some(cut))?;
        line = a.rows(&format!("| tstats count where {w} by _time span={span}s | eval t=_time"))?;
    }
    let tail = format!("{} | head 200", if find.is_empty() { String::new() } else { format!(" {}", q(find)) });
    let mut out = Vec::new();
    a.search(&export_spl(index, e, l, plan, cut, &tail)?, None, &mut |ev| {
        let made = envelope(&ev, plan, opt, dest, index, "작업 번호")?;
        let blank = made.is_none();
        let mut f = made.map_or(Value::Null, |mut m| m.event["fields"].take());
        if let Some(f) = f.as_object_mut() {
            f.shift_remove("rep_st");
        }
        let raw = text(&ev, "_raw");
        out.push(json!({"time": num(&ev, "rep_t"), "raw": raw.chars().take(10_000).collect::<String>(), "cut": raw.chars().count() > 10_000,
            "blank": blank, "host": ev.get("host"), "source": ev.get("source"), "sourcetype": source_type(&ev),
            "fields": if f.is_null() { json!({}) } else { f }}));
        Ok(())
    })?;
    let line: Vec<Value> = line.iter().map(|r| json!([int(r, "t"), int(r, "count")])).collect();
    Ok(json!({"events": out, "span": span, "timeline": line}))
}

pub fn dest_status(b: &Splunk, index: &str, e: i64, l: i64, sts: &[String]) -> Res<Value> {
    check_index(index)?;
    let exists = !b.rows(&format!("| eventcount summarize=false index={}", q(index)))?.is_empty();
    let (mut existing, mut keep) = (0, None);
    if exists {
        existing = one(&b.rows(&format!("| tstats count where {}", filter(index, e, l, sts, None)?))?);
        // 일반 계정은 보존 기간을 읽지 못할 수 있다
        keep = b.rows(&format!("| rest /services/data/indexes/{index} | stats min(frozenTimePeriodInSecs) as f")).ok()
            .and_then(|r| r.first().filter(|r| !text(r, "f").is_empty()).map(|r| int(r, "f")));
    }
    Ok(json!({"exists": exists, "existing": existing, "retention": keep}))
}

pub fn export_spl(index: &str, e: i64, l: i64, plan: &Plan, cut: Cut, tail: &str) -> Res<String> {
    let sts: Vec<String> = plan.keys().cloned().collect();
    let names: BTreeSet<&String> = plan.values().flat_map(|p| p.fields.keys()).collect();
    let mut f: Vec<String> = ["_time", "_raw", "_bkt", "_cd", "_sourcetype", "rep_t", "host", "source", "sourcetype"].map(String::from).into();
    f.extend(names.into_iter().map(|n| q(n)));
    Ok(format!("search {}{tail} | eval rep_t=_time | fields {}", filter(index, e, l, &sts, Some(cut))?, f.join(", ")))
}

pub fn zone(name: &str) -> Res<jiff::tz::TimeZone> {
    jiff::tz::TimeZone::get(name).map_err(|_| Fail::Splunk(format!("시간대가 올바르지 않습니다: {name}")))
}

fn date_fields(t: f64, tz: &str) -> Res<Vec<(&'static str, String)>> {
    let Ok(d) = jiff::Timestamp::from_second(t.floor() as i64) else { return fail("이벤트 시각이 올바르지 않습니다") };
    let d = d.to_zoned(zone(tz)?);
    let f = |s: &str| d.strftime(s).to_string();
    Ok(vec![("date_hour", d.hour().to_string()), ("date_mday", d.day().to_string()), ("date_minute", d.minute().to_string()),
        ("date_second", d.second().to_string()), ("date_year", d.year().to_string()), ("date_zone", "local".into()),
        ("date_month", f("%B").to_lowercase()), ("date_wday", f("%A").to_lowercase())])
}

/// 원본 이벤트의 위치(버킷+오프셋)로 만든 고유값. 다시 읽어도 같다.
pub fn rep_id(ev: &Row) -> Res<String> {
    let (b, c) = (text(ev, "_bkt"), text(ev, "_cd"));
    if b.is_empty() || c.is_empty() {
        return fail("A의 검색 결과에 _bkt/_cd가 없어 rep_id를 만들 수 없습니다");
    }
    Ok(Sha256::digest(format!("{b}|{c}")).iter().take(10).map(|x| format!("{x:02x}")).collect())
}

pub fn source_type(ev: &Row) -> &str {
    match text(ev, "_sourcetype") { "" => text(ev, "sourcetype"), s => s }
}

pub struct Envelope {
    pub event: Value,
    pub id: Option<String>,
    pub raw: usize,
}

/// 검색 결과 한 건 → HEC 이벤트. 빈 이벤트는 None.
pub fn envelope(ev: &Row, plan: &Plan, opt: &Opt, dest: &str, src: &str, job: &str) -> Res<Option<Envelope>> {
    let raw = text(ev, "_raw");
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let st = source_type(ev);
    let Some(p) = plan.get(st).or_else(|| plan.get(text(ev, "sourcetype"))) else {
        return fail(format!("조사 때 없던 sourcetype입니다: {st}"));
    };
    let mut fields = Map::new();
    for f in p.fields.keys() {
        let Some(v) = ev.get(f).filter(|v| !v.is_null()) else { continue };
        let mut v = v.clone();
        if doubled(&v) && p.doubled.contains(f) {
            if let Value::Array(a) = &mut v {
                a.truncate(a.len() / 2);
                if a.len() == 1 {
                    v = a.remove(0);
                }
            }
        }
        fields.insert(f.clone(), v);
    }
    if opt.fill_date && !fields.contains_key("date_hour") {
        for (k, v) in date_fields(num(ev, "rep_t"), &opt.tz)? {
            fields.insert(k.into(), v.into());
        }
    }
    let mut id = None;
    if opt.track {
        let r = rep_id(ev)?;
        fields.insert("rep_id".into(), r.clone().into());
        fields.insert("rep_src".into(), src.into());
        fields.insert("rep_job".into(), job.into());
        id = Some(r);
    }
    if opt.receiver {
        fields.insert("rep_st".into(), st.into());
    }
    let mut d = json!({"time": ev.get("rep_t"), "host": ev.get("host"), "source": ev.get("source"), "index": dest, "event": raw,
        "sourcetype": if opt.receiver { RECEIVER } else { st }});
    if !fields.is_empty() {
        d["fields"] = Value::Object(fields);
    }
    Ok(Some(Envelope { event: d, id, raw: raw.len() }))
}

/// rep_id → B에 있는 건수
pub type Ids = HashMap<String, i64>;

pub fn missing(have: &[String], want: &[String]) -> Vec<String> {
    want.iter().filter(|w| !have.contains(w)).cloned().collect::<BTreeSet<_>>().into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(v: Value) -> Row {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn makes_the_same_envelope() {
        let item = Item { sourcetype: "t".into(), count: 1, first: 0.0, last: 0.0, avg_bytes: 0,
            fields: [("a".to_string(), 1), ("b".to_string(), 1), ("c".to_string(), 1)].into_iter().collect(), doubled: vec!["a".into(), "b".into()] };
        let plan: Plan = [("t".to_string(), item)].into_iter().collect();
        let opt = Opt { fill_date: true, ..Opt::default() };
        let ev = row(json!({"_raw": "안녕", "_bkt": "main~1~X", "_cd": "1:23", "_sourcetype": "t", "sourcetype": "alias", "rep_t": "1794236400.123",
            "host": "h", "source": "s", "a": ["1", "1"], "b": ["1", "2", "1", "2"], "c": ["1", "1"]}));
        let m = envelope(&ev, &plan, &opt, "d", "src", "job").unwrap().unwrap();
        assert_eq!(m.raw, 6);
        // python: hashlib.sha256(b"main~1~X|1:23").hexdigest()[:20]
        assert_eq!(m.id.as_deref(), Some("0f059ce71a0d013f17c0"));
        let f = &m.event["fields"];
        assert_eq!((&f["a"], &f["b"], &f["c"]), (&json!("1"), &json!(["1", "2"]), &json!(["1", "1"])));
        assert_eq!((&f["date_hour"], &f["date_month"], &f["date_wday"], &f["date_year"]), (&json!("0"), &json!("november"), &json!("tuesday"), &json!("2026")));
        assert_eq!((&m.event["sourcetype"], &f["rep_st"], &m.event["time"]), (&json!("rep_in"), &json!("t"), &json!("1794236400.123")));
        assert!(envelope(&row(json!({"_raw": " \n"})), &plan, &opt, "d", "s", "j").unwrap().is_none());
    }
}
