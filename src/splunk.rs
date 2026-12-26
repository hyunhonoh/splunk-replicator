//! Splunk 접속: 관리 포트 검색(export)과 HEC 전송.
use crate::http::{Http, Url};
use crate::{fail, Fail, Res, Row};
use base64::Engine;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::time::{Duration, Instant};

/// SPL 큰따옴표 문자열로 감싼다.
pub fn q(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn check_index(name: &str) -> Res<&str> {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-';
    if name.is_empty() || name.len() > 80 || name.starts_with('-') || !name.chars().all(ok) {
        return fail(format!("인덱스 이름이 올바르지 않습니다: '{name}'"));
    }
    Ok(name)
}

fn partial(text: &str) -> bool {
    let t = text.to_lowercase();
    ["incomplete", "partial", "peer", "unable to distribute"].iter().any(|p| t.contains(p))
}

fn short(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn form(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect::<String>();
    pairs.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&")
}

/// 짝이 맞지 않는 \uD800~\uDFFF가 있으면 JSON으로 읽을 수 없어 '?'로 바꾼다.
fn fix_surrogates(line: &[u8]) -> Vec<u8> {
    let hex = |i: usize| -> Option<u32> {
        if line.get(i) == Some(&b'\\') && line.get(i + 1) == Some(&b'u') {
            return u32::from_str_radix(std::str::from_utf8(line.get(i + 2..i + 6)?).ok()?, 16).ok();
        }
        None
    };
    let (mut out, mut i) = (Vec::with_capacity(line.len()), 0);
    while i < line.len() {
        if line[i] != b'\\' {
            out.push(line[i]);
            i += 1;
            continue;
        }
        match hex(i) {
            Some(0xD800..=0xDBFF) if matches!(hex(i + 6), Some(0xDC00..=0xDFFF)) => {
                out.extend_from_slice(&line[i..i + 12]);
                i += 12;
            }
            Some(0xD800..=0xDFFF) => {
                out.push(b'?');
                i += 6;
            }
            _ => {
                out.extend_from_slice(&line[i..(i + 2).min(line.len())]);
                i += 2;
            }
        }
    }
    out
}

fn parse(line: &[u8]) -> Result<Value, serde_json::Error> {
    serde_json::from_slice(line).or_else(|e| serde_json::from_slice(&fix_surrogates(line)).map_err(|_| e))
}

/// 관리 포트(8089)로 검색한다.
pub struct Splunk {
    pub url: String,
    at: Url,
    verify: bool,
    auth: Option<String>,
}

impl Splunk {
    pub fn new(d: &Value) -> Res<Splunk> {
        let s = |k: &str| d[k].as_str().unwrap_or("");
        let url = s("url").trim().trim_end_matches('/').to_string();
        let auth = if !s("token").is_empty() {
            Some(format!("Bearer {}", s("token").trim()))
        } else if !s("user").is_empty() {
            let raw = format!("{}:{}", s("user"), s("password"));
            Some(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw)))
        } else {
            None
        };
        Ok(Splunk { at: Url::parse(&url)?, url, verify: d["verify"].as_bool().unwrap_or(true), auth })
    }

    fn heads(&self) -> Vec<(&str, &str)> {
        let mut h = vec![("Connection", "close")];
        if let Some(a) = &self.auth {
            h.push(("Authorization", a));
        }
        h
    }

    /// 결과를 한 줄씩 f에 넘긴다. 검색이 오류나 부분 결과를 알리면 실패한다.
    pub fn search(&self, spl: &str, range: Option<(i64, i64)>, f: &mut dyn FnMut(Row) -> Res<()>) -> Res<()> {
        let io = |e: std::io::Error| Fail::Splunk(format!("검색 연결 실패: {e}"));
        let (e, l) = range.map(|(e, l)| (e.to_string(), l.to_string())).unwrap_or(("0".into(), String::new()));
        let mut p = vec![("search", spl), ("output_mode", "json"), ("preview", "0"), ("adhoc_search_level", "fast"), ("earliest_time", &e)];
        if !l.is_empty() {
            p.push(("latest_time", &l));
        }
        let mut c = Http::connect(&self.at, self.verify, Duration::from_secs(600)).map_err(io)?;
        let mut h = self.heads();
        h.push(("Content-Type", "application/x-www-form-urlencoded"));
        let mut r = c.request("POST", "/servicesNS/nobody/search/search/jobs/export", &h, form(&p).as_bytes()).map_err(io)?;
        if r.status == 401 {
            return fail("로그인 실패(401): 계정이나 토큰을 확인하세요");
        }
        if r.status != 200 {
            let mut b = Vec::new();
            let _ = r.body.by_ref().take(400).read_to_end(&mut b);
            return fail(format!("검색 실패(HTTP {}): {}", r.status, String::from_utf8_lossy(&b)));
        }
        let mut lines = BufReader::with_capacity(64 * 1024, r.body);
        let mut b = Vec::new();
        loop {
            b.clear();
            if lines.read_until(b'\n', &mut b).map_err(io)? == 0 {
                return Ok(());
            }
            if b.trim_ascii().is_empty() {
                continue;
            }
            let mut row = parse(&b).map_err(|e| Fail::Splunk(format!("검색 결과를 읽을 수 없습니다: {e}")))?;
            for m in row["messages"].as_array().into_iter().flatten() {
                // 일부 인덱서가 빠진 결과로 복제하면 누락을 알 수 없으므로 경고도 막는다
                let (kind, text) = (m["type"].as_str().unwrap_or(""), m["text"].as_str().unwrap_or(""));
                if matches!(kind, "FATAL" | "ERROR") || (kind == "WARN" && partial(text)) {
                    return fail(if partial(text) {
                        format!("인덱서 일부가 응답하지 않아 결과가 불완전합니다. 복구된 뒤 다시 하세요 ({})", short(text, 160))
                    } else {
                        format!("검색 오류: {text}")
                    });
                }
            }
            if let Value::Object(m) = row["result"].take() {
                if !m.is_empty() {
                    f(m)?;
                }
            }
        }
    }

    pub fn rows(&self, spl: &str) -> Res<Vec<Row>> {
        self.rows_in(spl, None)
    }

    pub fn rows_in(&self, spl: &str, range: Option<(i64, i64)>) -> Res<Vec<Row>> {
        let mut out = Vec::new();
        self.search(spl, range, &mut |r| { out.push(r); Ok(()) })?;
        Ok(out)
    }

    /// 로그인을 확인하고 서버 이름과 버전을 돌려준다. 일반 계정은 정보가 없을 수 있다.
    pub fn info(&self) -> Res<Value> {
        if self.rows("| makeresults | eval ok=1")?.is_empty() {
            return fail("검색 결과가 비어 있습니다. 계정의 검색 권한을 확인하세요");
        }
        let get = || -> Option<Value> {
            let mut c = Http::connect(&self.at, self.verify, Duration::from_secs(30)).ok()?;
            let mut b = Vec::new();
            c.request("GET", "/services/server/info?output_mode=json", &self.heads(), b"").ok()?.body.read_to_end(&mut b).ok()?;
            Some(serde_json::from_slice::<Value>(&b).ok()?["entry"][0]["content"].take())
        };
        let c = get().unwrap_or(Value::Null);
        Ok(json!({"serverName": c["serverName"].as_str().unwrap_or(&self.url), "version": c["version"].as_str().unwrap_or("?")}))
    }
}

/// B의 HEC(8088). 작업자마다 하나씩 만들어 연결을 유지한다.
pub struct Hec {
    url: Url,
    auth: String,
    verify: bool,
    channel: String,
    conn: Option<Http>,
    used: Instant,
    cookie: String,
}

impl Hec {
    pub fn new(url: &str, token: &str, verify: bool) -> Res<Hec> {
        let h = crate::random_hex(16);
        // ACK를 켠 토큰은 채널(GUID)이 필요하다
        let channel = format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
        Ok(Hec { url: Url::parse(url)?, auth: format!("Splunk {}", token.trim()), verify, channel, conn: None, used: Instant::now(), cookie: String::new() })
    }

    fn call(&mut self, body: &[u8]) -> Res<(u16, Value)> {
        // 오래 쉰 연결은 상대가 이미 닫았을 수 있어 새로 연결한다
        if self.used.elapsed() > Duration::from_secs(5) {
            self.conn = None;
        }
        let mut c = match self.conn.take() {
            Some(c) => c,
            None => Http::connect(&self.url, self.verify, Duration::from_secs(60)).map_err(|e| Fail::Splunk(format!("HEC 연결 실패: {e}")))?,
        };
        let mut h = vec![("Authorization", self.auth.as_str()), ("X-Splunk-Request-Channel", &self.channel), ("Content-Type", "application/json")];
        if !self.cookie.is_empty() {
            h.push(("Cookie", &self.cookie));
        }
        let lost = |e: std::io::Error| Fail::Uncertain(format!("HEC 응답을 받지 못함: {e}"));
        let mut r = c.request("POST", "/services/collector/event", &h, body).map_err(lost)?;
        let mut b = Vec::new();
        r.body.read_to_end(&mut b).map_err(lost)?;
        let (status, keep, cookies) = (r.status, r.keep, r.cookies);
        if !cookies.is_empty() {
            self.cookie = cookies.join("; ");
        }
        if keep {
            self.conn = Some(c);
        }
        self.used = Instant::now();
        let v = serde_json::from_slice::<Value>(&b).ok().filter(Value::is_object)
            .unwrap_or_else(|| json!({"text": short(&String::from_utf8_lossy(&b), 200)}));
        Ok((status, v))
    }

    /// 이벤트를 넣지 않고 토큰을 확인한다: 빈 요청에 '데이터 없음(5)'이 오면 토큰은 유효하다.
    pub fn check(&mut self) -> Res<Value> {
        let (status, r) = self.call(b"")?;
        self.conn = None;
        if r["code"] == 5 {
            return Ok(json!("HEC 토큰 정상"));
        }
        fail(format!("HEC 확인 실패(HTTP {status}): {}", r["text"].as_str().unwrap_or("")))
    }

    /// 한 묶음을 보낸다. 바쁘다는 거절(429·503)은 기다렸다 다시 보낸다.
    pub fn send(&mut self, body: &[u8]) -> Res<()> {
        let (mut delay, mut last) = (1, 0);
        for _ in 0..8 {
            let (status, r) = self.call(body)?;
            if status == 200 {
                // ACK 토큰이어도 기다리지 않는다(클러스터에서는 너무 느리다). 저장 여부는 검증 단계가 B를 검색해 확인한다.
                return Ok(());
            }
            let (coded, text) = (r.get("code").is_some(), r["text"].as_str().unwrap_or("").to_string());
            if matches!(status, 429 | 503) && coded {
                // Splunk가 직접 거절: 저장되지 않음
                std::thread::sleep(Duration::from_secs(delay));
                delay = (delay * 2).min(30);
                last = status;
                continue;
            }
            if !coded || r.get("invalid-event-number").is_some() {
                // 중간 장비의 응답이거나, 묶음 앞부분은 저장됐을 수 있다
                return Err(Fail::Uncertain(format!("HEC 응답 이상(HTTP {status}): {text}")));
            }
            return fail(format!("HEC 거절(HTTP {status}, 코드 {}): {text}", r["code"]));
        }
        fail(format!("B의 HEC가 계속 바쁩니다(HTTP {last})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surrogates() {
        let v = parse(br#"{"a":"x\ud800y","b":"\ud83d\ude00","c":"\\ud800"}"#).unwrap();
        assert_eq!((v["a"].as_str(), v["b"].as_str(), v["c"].as_str()), (Some("x?y"), Some("😀"), Some("\\ud800")));
    }

    #[test]
    fn names_and_urls() {
        assert!(check_index("rep_main").is_ok());
        for bad in ["", "-a", "A", "a b", "a|b", "a\"b"] {
            assert!(check_index(bad).is_err(), "{bad}");
        }
        let u = Url::parse("https://[::1]:8089/x").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.tls), ("::1", 8089, true));
        assert_eq!(Url::parse("b-hec").unwrap().port, 443);
        for bad in ["ftp://a", "https://", "https://a:b", "https://u@h"] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(q(r#"a"\b"#), r#""a\"\\b""#);
        assert_eq!(form(&[("a", "가 &=")]), "a=%EA%B0%80%20%26%3D");
    }
}
