//! HTTP/1.1 접속. 연결 실패(보내지 않음)와 보낸 뒤의 실패를 구분하려고 직접 다룬다.
use crate::{fail, Res};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme, StreamOwned};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const MAX_HEAD: u64 = 64 * 1024;

pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl Url {
    pub fn parse(url: &str) -> Res<Url> {
        let bad = || fail(format!("주소가 올바르지 않습니다: {url}"));
        let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return bad(),
        };
        let at = rest.split(['/', '?', '#']).next().unwrap_or("");
        if at.contains('@') || at.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return bad();
        }
        let (host, port) = if let Some(v6) = at.strip_prefix('[') {
            match v6.split_once(']') {
                Some((h, p)) => (h, p.strip_prefix(':').unwrap_or("")),
                None => return bad(),
            }
        } else {
            at.rsplit_once(':').unwrap_or((at, ""))
        };
        let port = match port {
            "" => if tls { 443 } else { 80 },
            p => match p.parse() {
                Ok(p) => p,
                Err(_) => return bad(),
            },
        };
        if host.is_empty() {
            return bad();
        }
        Ok(Url { tls, host: host.into(), port })
    }

    fn host_header(&self) -> String {
        if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }
}

/// '인증서 확인'을 끈 접속용: 무엇이든 받아들인다.
#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime)
        -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider().signature_verification_algorithms.supported_schemes()
    }
}

/// ring은 양자내성 알고리즘이 없어 폐기 예정 표시가 있지만, C 도구 없이 윈도우용으로 빌드할 수 있어 쓴다.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn config(verify: bool) -> Arc<ClientConfig> {
    static ON: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static OFF: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let base = || ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions().expect("TLS 설정");
    if verify {
        ON.get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            Arc::new(base().with_root_certificates(roots).with_no_client_auth())
        }).clone()
    } else {
        OFF.get_or_init(|| Arc::new(base().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth())).clone()
    }
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self { Stream::Plain(s) => s.read(b), Stream::Tls(s) => s.read(b) }
    }
}

impl Write for Stream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self { Stream::Plain(s) => s.write(b), Stream::Tls(s) => s.write(b) }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self { Stream::Plain(s) => s.flush(), Stream::Tls(s) => s.flush() }
    }
}

pub struct Http {
    r: BufReader<Stream>,
    host: String,
}

pub struct Response<'a> {
    pub status: u16,
    pub cookies: Vec<String>,
    /// 본문을 다 읽은 뒤 이 연결을 다시 써도 되는지
    pub keep: bool,
    pub body: Body<'a>,
}

impl Http {
    /// TLS 협상까지 끝낸다. 여기서 실패하면 요청은 전혀 나가지 않은 것이다.
    pub fn connect(url: &Url, verify: bool, timeout: Duration) -> io::Result<Http> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "주소를 찾을 수 없습니다");
        let mut sock = None;
        for a in (url.host.as_str(), url.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&a, Duration::from_secs(30)) {
                Ok(s) => { sock = Some(s); break }
                Err(e) => last = e,
            }
        }
        let Some(mut s) = sock else { return Err(last) };
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        let stream = if url.tls {
            let name = ServerName::try_from(url.host.clone()).map_err(io::Error::other)?;
            let mut c = ClientConnection::new(config(verify), name).map_err(io::Error::other)?;
            while c.is_handshaking() {
                c.complete_io(&mut s).map_err(|e| if e.to_string().contains("certificate") {
                    io::Error::other(format!("{e} — 자체 서명 인증서라면 'TLS 인증서 확인'을 끄세요"))
                } else { e })?;
            }
            Stream::Tls(Box::new(StreamOwned::new(c, s)))
        } else {
            Stream::Plain(s)
        };
        Ok(Http { r: BufReader::with_capacity(64 * 1024, stream), host: url.host_header() })
    }

    pub fn request(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> io::Result<Response<'_>> {
        let mut h = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n", self.host, body.len());
        for (k, v) in headers {
            if v.contains(['\r', '\n']) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "헤더 값에 줄바꿈이 있습니다"));
            }
            h += &format!("{k}: {v}\r\n");
        }
        h += "\r\n";
        let w = self.r.get_mut();
        w.write_all(h.as_bytes())?;
        w.write_all(body)?;
        w.flush()?;
        loop {
            let (first, heads) = read_head(&mut self.r)?;
            let status: u16 = first.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| invalid("HTTP 응답이 아닙니다"))?;
            if (100..200).contains(&status) {
                continue;
            }
            let get = |n: &str| heads.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
            let chunked = get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
            let kind = if status == 204 || status == 304 { Kind::Len(0) }
                else if chunked { Kind::Chunk(0, true) }
                else if let Some(v) = get("content-length") { Kind::Len(v.parse().map_err(|_| invalid("Content-Length 오류"))?) }
                else { Kind::End };
            let close = get("connection").is_some_and(|v| v.eq_ignore_ascii_case("close")) || first.starts_with("HTTP/1.0");
            let cookies = heads.iter().filter(|(k, _)| k == "set-cookie")
                .map(|(_, v)| v.split(';').next().unwrap_or("").to_string()).collect();
            let keep = !close && !matches!(kind, Kind::End);
            return Ok(Response { status, cookies, keep, body: Body { r: &mut self.r, kind } });
        }
    }
}

fn invalid(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

/// 첫 줄과 헤더(이름은 소문자). 서버 쪽도 함께 쓴다.
pub fn read_head(r: &mut impl BufRead) -> io::Result<(String, Vec<(String, String)>)> {
    let mut lines = Vec::new();
    let mut r = r.take(MAX_HEAD);
    loop {
        let mut b = Vec::new();
        r.read_until(b'\n', &mut b)?;
        if b.pop() != Some(b'\n') {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "연결이 끊겼습니다"));
        }
        if b.last() == Some(&b'\r') {
            b.pop();
        }
        if b.is_empty() {
            if lines.is_empty() { continue }
            break;
        }
        lines.push(String::from_utf8_lossy(&b).into_owned());
    }
    let first = lines.remove(0);
    let heads = lines.iter().filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    Ok((first, heads))
}

enum Kind {
    Len(u64),
    /// 남은 조각 크기, 첫 조각인지
    Chunk(u64, bool),
    End,
}

pub struct Body<'a> {
    r: &'a mut BufReader<Stream>,
    kind: Kind,
}

impl Read for Body<'_> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        if let Kind::Chunk(0, first) = self.kind {
            let mut line = String::new();
            if !first {
                self.r.read_line(&mut line)?;
                line.clear();
            }
            self.r.by_ref().take(1024).read_line(&mut line)?;
            let n = u64::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "응답이 중간에 끊겼습니다"))?;
            if n == 0 {
                loop {
                    line.clear();
                    if self.r.read_line(&mut line)? == 0 || line.trim().is_empty() { break }
                }
                self.kind = Kind::Len(0);
                return Ok(0);
            }
            self.kind = Kind::Chunk(n, false);
        }
        let left = match &mut self.kind {
            Kind::End => return self.r.read(b),
            Kind::Len(0) => return Ok(0),
            Kind::Len(n) | Kind::Chunk(n, _) => n,
        };
        let most = (*left).min(b.len() as u64) as usize;
        let n = self.r.read(&mut b[..most])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "응답이 중간에 끊겼습니다"));
        }
        *left -= n as u64;
        Ok(n)
    }
}
