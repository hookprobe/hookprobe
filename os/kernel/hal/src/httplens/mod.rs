// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The HTTP lens's per-message analysis: Neuro's web rules **v5** (doc 97), transcribed from
//! `tools/neuro-research/lab/http_rules_v5.py` and the files it inherits (`http_rules_v4.py`, `http_rules_v2.py`,
//! `http_rules.py`). Observe-only, bench only (operator go 2026-12-09, Neuro's GO of the same day).
//!
//! What lives here is what decides a count: the request predicate, the head / body split, the request target and
//! path, the `%XX` decoding, the eight H1 signatures (R-W1 scope, R-W2 boundaries, R-W3 no DOTALL, R-W5 XSS tag
//! context), H3's tool User-Agent, H4's sensitive paths, H6's credential values, and the response status class.
//! The patterns are v5's own, character for character (`re::Re` reads Python's syntax); the windows and incidents
//! (H2, H4, H5, H6 thresholds and the incident unit) are kept by the caller.
//!
//! Parity (Neuro's condition before any bench look): `tools/build/httplens-parity` runs this module over pcaps and
//! prints the same JSON line as `http_rules_v5.py`.

pub mod agg;
pub mod re;

use re::Re;

/// v1's request methods (a payload that starts with one of them is a request head).
pub const METHODS: [&[u8]; 10] =
    [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"TRACE ", b"CONNECT ", b"PROPFIND "];

/// The H1 signatures in v5's order, with v5's names.
pub const SIG_NAMES: [&str; 8] = ["jndi", "sqli", "xss", "traversal", "lfi", "cmdi", "ssti", "rce_misc"];

/// The patterns, as `http_rules_v5.SIGS` holds them (v1, with v2's `lfi`, v4's `cmdi` and `rce_misc`, v5's `xss`).
/// Each is the Python raw-bytes literal with the source's line continuations joined.
pub const SIG_PATTERNS: [&[u8]; 8] = [
    // jndi (v1)
    br"\$\{\s*(jndi|lower|upper|env|sys|::-)",
    // sqli (v1)
    br"(union(\s|/\*.*?\*/|\+)+(all(\s|\+)+)?select|'\s*or\s*'?\d'?\s*=\s*'?\d|sleep\(\s*\d+\s*\)|benchmark\(|information_schema|waitfor\s+delay)",
    // xss (v5, R-W5)
    br#"(<script\b|<[a-z][a-z0-9]*\b[^>]*?[\s/\"']on[a-z]+\s*=|<[a-z][a-z0-9]*\b[^>]*?\b(href|src|action|formaction)\s*=\s*[\"']?\s*javascript:)"#,
    // traversal (v1)
    br"(\.\./|\.\.%2f|%2e%2e/|%2e%2e%2f|\.\.\\)",
    // lfi (v2)
    br"(/etc/passwd|/etc/shadow|win\.ini|/proc/self/environ|php://|data://text)",
    // cmdi (v4, R-W2)
    br"([;|`]\s*(id|whoami|uname|(ba)?sh)(?![\w=-])|[;|`]\s*(cat|wget|curl|nc)\s|\$\(\s*(id|whoami|uname|wget|curl)\b|/bin/(ba)?sh\b)",
    // ssti (v1)
    br"(\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=)",
    // rce_misc (v4, R-W3)
    br"(cmd\.exe|powershell|/cgi-bin/\S*(;|%3b)|\bxp_cmdshell\b|%\{\s*\(#|\(#_memberaccess|ognl\.ognlcontext|class\.module\.classloader)",
];

/// R-W1: the only signature that scans the whole head (header injection is how Log4Shell is delivered).
pub const HEAD_SIG: usize = 0;

/// v1 `TOOL_UA`.
pub const TOOL_UA: &[u8] = br"(nuclei|sqlmap|nikto|ffuf|gobuster|dirbuster|wfuzz|masscan|zgrab|nmap|acunetix|nessus|openvas|w3af|burp|feroxbuster|whatweb|wpscan|jaeles|xray)";

/// v2 `SENSITIVE` (used with `re.match`, on the path).
pub const SENSITIVE: &[u8] = br"^/(\.git(/|$)|\.env|\.svn|\.hg|\.ds_store|\.htaccess|\.htpasswd|wp-login\.php|wp-admin|wp-config|xmlrpc\.php|phpmyadmin|pma(/|$)|adminer|server-status|server-info|actuator|\.aws|\.ssh|id_rsa|config\.php|web\.config|backup|\.bak|.*\.(bak|old|sql|swp)$|admin/config|console(/|$)|manager/html|jmx-console|solr/admin/cores|_profiler|telescope|debug(/|$)|graphql|swagger|api-docs|openapi)";

/// v4 `TEXT_BODY` (searched in the head): only a parameter body is scanned.
pub const TEXT_BODY: &[u8] = br"\r\ncontent-type:\s*application/(x-www-form-urlencoded|[\w.+-]*json)";

/// Thresholds (v1 / v2 / v4).
pub const BURST_REQ: u32 = 50;
pub const BURST_PATHS: usize = 40;
pub const SENS_MIN: usize = 3;
pub const SLOW_PATHS: usize = 20;
pub const BF_MIN: usize = 10;
/// Head and body are each cut at 4096 bytes, as v5 does.
pub const CUT: usize = 4096;
/// Most credential values kept from one request (v5 keeps them all; a request with more is counted by the caller).
pub const MAX_CREDS: usize = 16;

/// The compiled patterns. Build once (`Lens::new`), reuse for every message.
pub struct Lens {
    sigs: [Re; 8],
    tool_ua: Re,
    sensitive: Re,
    text_body: Re,
}

/// What one request contributes (the caller keys it by source, server and time).
pub struct Request<'a> {
    /// Bit k set = H1 signature `SIG_NAMES[k]` matched.
    pub sigs: u8,
    /// H3: the User-Agent names an attack tool.
    pub tool_ua: bool,
    /// The path (the target before the first `?`), as sent.
    pub path: &'a [u8],
    /// H4: the path is a well-known sensitive path (the caller lower-cases it before counting distinct ones).
    pub sensitive: bool,
    /// H6: hashes of the credential values in this request (`creds[..ncreds]`).
    pub creds: [u64; MAX_CREDS],
    pub ncreds: usize,
    /// More credential values than `MAX_CREDS` were seen.
    pub creds_overflow: bool,
}

/// FNV-1a 64 (v5 uses blake2b-64 only to tell values apart; any 64-bit hash counts the same distinct values unless
/// two collide).
pub fn hash64(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for p in parts {
        for &b in *p {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

/// `hash64(&[&s.to_ascii_lowercase()])` without the copy (H4 counts sensitive paths case-folded).
pub fn hash64_lower(s: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// `bytes.startswith(METHODS)`.
pub fn is_request(pl: &[u8]) -> bool {
    METHODS.iter().any(|m| pl.starts_with(m))
}

/// A response status line: the status class digit (`pl[9:10]`), or 0 when the line is too short to have one.
/// `None` = not a response.
pub fn response_class(pl: &[u8]) -> Option<u8> {
    if !pl.starts_with(b"HTTP/1.") {
        return None;
    }
    Some(pl.get(9).copied().unwrap_or(0))
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || h.len() < n.len() {
        return if n.is_empty() { Some(0) } else { None };
    }
    (0..=h.len() - n.len()).find(|&i| &h[i..i + n.len()] == n)
}

fn find_ci(h: &[u8], n: &[u8]) -> Option<usize> {
    if h.len() < n.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

fn hexv(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `urllib.parse.unquote_to_bytes(s)`, written to `out`; returns the length (`out` must be at least `s.len()`).
pub fn unquote(s: &[u8], out: &mut [u8]) -> usize {
    let (mut i, mut o) = (0, 0);
    while i < s.len() {
        if s[i] == b'%' {
            if let (Some(a), Some(b)) = (s.get(i + 1).and_then(|&x| hexv(x)), s.get(i + 2).and_then(|&x| hexv(x))) {
                out[o] = a << 4 | b;
                o += 1;
                i += 3;
                continue;
            }
        }
        out[o] = s[i];
        o += 1;
        i += 1;
    }
    o
}

/// The value `re.search(rb"\r\nuser-agent:([^\r\n]*)", head, re.I).group(1)`, if any.
fn user_agent(head: &[u8]) -> Option<&[u8]> {
    let k = find_ci(head, b"\r\nuser-agent:")?;
    let v = &head[k + 13..];
    let e = v.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(v.len());
    Some(&v[..e])
}

const CRED_KEYS: [&[u8]; 6] = [b"pass", b"passwd", b"password", b"pwd", b"pw", b"pass_word"];
const CRED_JSON_KEYS: [&[u8]; 5] = [b"pass", b"passwd", b"password", b"pwd", b"pw"];

/// The key `(?:pass|passwd|password|pwd|pw|pass_?word)` followed by `=` at `s[k..]`: the index after the `=`.
fn cred_key_eq(s: &[u8], k: usize) -> Option<usize> {
    CRED_KEYS.iter().find_map(|key| {
        let e = k + key.len();
        (e < s.len() && s[k..e].eq_ignore_ascii_case(key) && s[e] == b'=').then_some(e + 1)
    })
}

/// `re.finditer(rb"(?:^|[?&;])(?:pass|passwd|password|pwd|pw|pass_?word)=([^&\s]*)", s, re.I)`: each value.
fn creds_form<'a>(s: &'a [u8], mut f: impl FnMut(&'a [u8])) {
    let mut i = 0;
    while i <= s.len() {
        // the alternatives in Python's order: `^` (only at 0), then one of `?&;`
        let mut v0 = None;
        if i == 0 {
            v0 = cred_key_eq(s, 0);
        }
        if v0.is_none() && i < s.len() && matches!(s[i], b'?' | b'&' | b';') {
            v0 = cred_key_eq(s, i + 1);
        }
        match v0 {
            Some(v) => {
                let e = s[v..].iter().position(|&b| b == b'&' || re::is_space(b)).map_or(s.len(), |p| v + p);
                f(&s[v..e]);
                // the next search starts at the end of this match (an empty match would advance by one; a match here
                // always has at least the key and '=')
                i = e;
            }
            None => i += 1,
        }
    }
}

/// `re.finditer(rb"\"(?:pass|passwd|password|pwd|pw)\"\s*:\s*\"([^\"]*)\"", s, re.I)`: each value.
fn creds_json<'a>(s: &'a [u8], mut f: impl FnMut(&'a [u8])) {
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'"' {
            i += 1;
            continue;
        }
        let mut hit = None;
        for key in CRED_JSON_KEYS {
            let mut j = i + 1;
            let e = j + key.len();
            if e >= s.len() || !s[j..e].eq_ignore_ascii_case(key) || s[e] != b'"' {
                continue;
            }
            j = e + 1;
            while j < s.len() && re::is_space(s[j]) {
                j += 1;
            }
            if j >= s.len() || s[j] != b':' {
                continue;
            }
            j += 1;
            while j < s.len() && re::is_space(s[j]) {
                j += 1;
            }
            if j >= s.len() || s[j] != b'"' {
                continue;
            }
            j += 1;
            let v = j;
            while j < s.len() && s[j] != b'"' {
                j += 1;
            }
            if j >= s.len() {
                continue; // no closing quote: no match at this start
            }
            hit = Some((v, j));
            break;
        }
        match hit {
            Some((v, e)) => {
                f(&s[v..e]);
                i = e + 1;
            }
            None => i += 1,
        }
    }
}

/// `re.search(rb"\r\nauthorization:\s*basic\s+([^\r\n]*)", head, re.I)`: the value (not yet stripped).
fn basic_auth(head: &[u8]) -> Option<&[u8]> {
    let mut from = 0;
    while let Some(k0) = find_ci(&head[from..], b"\r\nauthorization:") {
        let k = from + k0;
        let mut j = k + 16;
        while j < head.len() && re::is_space(head[j]) {
            j += 1;
        }
        if head.len() >= j + 5 && head[j..j + 5].eq_ignore_ascii_case(b"basic") {
            let mut m = j + 5;
            let s0 = m;
            while m < head.len() && re::is_space(head[m]) {
                m += 1;
            }
            if m > s0 {
                let e = head[m..].iter().position(|&b| b == b'\r' || b == b'\n').map_or(head.len(), |p| m + p);
                return Some(&head[m..e]);
            }
        }
        from = k + 1;
    }
    None
}

/// Python `bytes.strip()` (ASCII whitespace).
fn strip(v: &[u8]) -> &[u8] {
    let a = v.iter().position(|&b| !re::is_space(b)).unwrap_or(v.len());
    let e = v.iter().rposition(|&b| !re::is_space(b)).map_or(a, |p| p + 1);
    &v[a..e]
}

/// Scratch space for one request (the decoded copies). About 33 KiB: keep it static or on a large stack.
pub struct Scratch {
    text: [u8; 4 * CUT + 8],
    htext: [u8; 2 * CUT + 2],
}

impl Scratch {
    pub const fn new() -> Scratch {
        Scratch { text: [0; 4 * CUT + 8], htext: [0; 2 * CUT + 2] }
    }
}

impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}

impl Lens {
    /// Compile v5's patterns (they are fixed: a failure is a transcription bug, caught by the host tests).
    pub fn new() -> Result<Lens, re::Error> {
        let mut sigs: [Option<Re>; 8] = Default::default();
        for (k, p) in SIG_PATTERNS.iter().enumerate() {
            sigs[k] = Some(Re::new(p)?);
        }
        let sigs = sigs.map(|r| r.unwrap_or_else(|| unreachable!()));
        Ok(Lens { sigs, tool_ua: Re::new(TOOL_UA)?, sensitive: Re::new(SENSITIVE)?, text_body: Re::new(TEXT_BODY)? })
    }

    /// One request head (`is_request(pl)` must hold). Follows `analyse_frames` line by line.
    pub fn request<'a>(&self, pl: &'a [u8], sc: &mut Scratch) -> Request<'a> {
        // parts = pl.split(b"\r\n\r\n", 1); head = parts[0][:4096]
        let (h0, rest) = match find(pl, b"\r\n\r\n") {
            Some(k) => (&pl[..k], Some(&pl[k + 4..])),
            None => (pl, None),
        };
        let head = &h0[..h0.len().min(CUT)];
        // body = parts[1][:4096] if len(parts) > 1 and TEXT_BODY.search(head) else b""
        let body: &[u8] = match rest {
            Some(b) if self.text_body.search(head) => &b[..b.len().min(CUT)],
            _ => b"",
        };
        // line = head.split(b"\r\n", 1)[0].split(b" "); target = line[1] if len(line) > 1 else b""
        let line = match find(head, b"\r\n") {
            Some(k) => &head[..k],
            None => head,
        };
        let target: &[u8] = match line.iter().position(|&b| b == b' ') {
            Some(a) => {
                let r = &line[a + 1..];
                &r[..r.iter().position(|&b| b == b' ').unwrap_or(r.len())]
            }
            None => b"",
        };
        let path = &target[..target.iter().position(|&b| b == b'?').unwrap_or(target.len())];
        // scoped = target + b"\n" + body; text = scoped + b"\n" + unquote(scoped)
        let t = &mut sc.text;
        let mut n = 0;
        for part in [target, b"\n", body] {
            t[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        let scoped_len = n;
        t[n] = b'\n';
        n += 1;
        let (a, b) = t.split_at_mut(n);
        n += unquote(&a[..scoped_len], b);
        let text_len = n;
        // htext = head + b"\n" + unquote(head)
        let h = &mut sc.htext;
        h[..head.len()].copy_from_slice(head);
        h[head.len()] = b'\n';
        let (a, b) = h.split_at_mut(head.len() + 1);
        let hn = head.len() + 1 + unquote(&a[..head.len()], b);
        let mut sigs = 0u8;
        for (k, rx) in self.sigs.iter().enumerate() {
            let hay = if k == HEAD_SIG { &sc.htext[..hn] } else { &sc.text[..text_len] };
            if rx.search(hay) {
                sigs |= 1 << k;
            }
        }
        let tool_ua = user_agent(head).is_some_and(|v| self.tool_ua.search(v));
        let sensitive = self.sensitive.is_match_start(path);
        // creds(target, body, head)
        let mut creds = [0u64; MAX_CREDS];
        let mut nc = 0usize;
        let mut over = false;
        let mut put = |h: u64| {
            if creds[..nc].contains(&h) {
                return;
            }
            if nc < MAX_CREDS {
                creds[nc] = h;
                nc += 1;
            } else {
                over = true;
            }
        };
        let q: &[u8] = match target.iter().position(|&b| b == b'?') {
            Some(k) => &target[k + 1..],
            None => b"",
        };
        for s in [q, body] {
            creds_form(s, |v| put(hash64(&[b"v:", v])));
            creds_json(s, |v| put(hash64(&[b"v:", v])));
        }
        if let Some(v) = basic_auth(head) {
            put(hash64(&[b"v:", b"basic:", strip(v)]));
        }
        Request { sigs, tool_ua, path, sensitive, creds, ncreds: nc, creds_overflow: over }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::boxed::Box;

    fn lens() -> (Lens, Box<Scratch>) {
        (Lens::new().expect("v5 patterns compile"), Box::new(Scratch::new()))
    }

    fn sig(l: &Lens, sc: &mut Scratch, req: &str) -> u8 {
        l.request(req.as_bytes(), sc).sigs
    }

    #[test]
    fn patterns_compile_and_fit() {
        for p in SIG_PATTERNS.iter().chain([TOOL_UA, SENSITIVE, TEXT_BODY].iter()) {
            let r = Re::new(p).expect("compiles");
            assert!(r.len() < re::MAXI);
        }
    }

    #[test]
    fn unquote_like_python() {
        let mut o = [0u8; 64];
        let n = unquote(b"a%41%4g%%41%", &mut o);
        assert_eq!(&o[..n], b"aA%4g%A%");
        let n = unquote(b"%2", &mut o);
        assert_eq!(&o[..n], b"%2");
    }

    #[test]
    fn r_w1_scope_and_r_w5_xss() {
        let (l, mut sc) = lens();
        let xss = 1 << 2;
        assert_eq!(sig(&l, &mut sc, "GET /?next=javascript:alert(1) HTTP/1.1\r\n\r\n") & xss, 0);
        assert_eq!(sig(&l, &mut sc, "GET /?q=onload=1 HTTP/1.1\r\n\r\n") & xss, 0);
        assert_ne!(sig(&l, &mut sc, "GET /?q=<svg%20onload=alert(1)> HTTP/1.1\r\n\r\n") & xss, 0);
        assert_ne!(sig(&l, &mut sc, "GET /?q=%3Cscript%3E HTTP/1.1\r\n\r\n") & xss, 0);
        // a header value is out of H1's scope (R-W1), jndi excepted
        assert_eq!(sig(&l, &mut sc, "GET / HTTP/1.1\r\nCookie: a=<script>\r\n\r\n"), 0);
        assert_eq!(sig(&l, &mut sc, "GET / HTTP/1.1\r\nX-Api: ${jndi:ldap://x}\r\n\r\n"), 1);
    }

    #[test]
    fn r_w2_boundaries() {
        let (l, mut sc) = lens();
        let cmdi = 1 << 5;
        assert_eq!(sig(&l, &mut sc, "GET /?a=1;identity HTTP/1.1\r\n\r\n") & cmdi, 0);
        assert_eq!(sig(&l, &mut sc, "GET /?a=1;category HTTP/1.1\r\n\r\n") & cmdi, 0);
        assert_ne!(sig(&l, &mut sc, "GET /?a=1;id HTTP/1.1\r\n\r\n") & cmdi, 0);
        assert_ne!(sig(&l, &mut sc, "GET /?a=1%3Bwget%20x HTTP/1.1\r\n\r\n") & cmdi, 0);
    }

    #[test]
    fn body_only_when_parameter_body() {
        let (l, mut sc) = lens();
        let form = "POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=x' or '1'='1";
        assert_ne!(sig(&l, &mut sc, form) & (1 << 1), 0);
        let xml = "POST /soap HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<a href=\"../x\"/>";
        assert_eq!(sig(&l, &mut sc, xml), 0);
    }

    #[test]
    fn tool_ua_sensitive_creds() {
        let (l, mut sc) = lens();
        let r = l.request(b"GET /.git/config HTTP/1.1\r\nUser-Agent: Mozilla Nuclei\r\n\r\n", &mut sc);
        assert!(r.tool_ua && r.sensitive && r.path == b"/.git/config");
        let r = l.request(b"GET /index.html HTTP/1.1\r\n\r\n", &mut sc);
        assert!(!r.tool_ua && !r.sensitive);
        assert!(l.request(b"GET /db.SQL HTTP/1.1\r\n\r\n", &mut sc).sensitive);
        let r = l.request(b"GET /login?user=a&Password=s1&pw= HTTP/1.1\r\nAuthorization: Basic  YWI= \r\n\r\n", &mut sc);
        assert_eq!(r.ncreds, 3); // "s1", "" and "basic:YWI="
        let r = l.request(b"POST /api HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"password\" : \"x\", \"pw\":\"y\"}", &mut sc);
        assert_eq!(r.ncreds, 2);
    }

    #[test]
    fn target_split_like_python() {
        let (l, mut sc) = lens();
        // two spaces: line.split(b" ")[1] is empty
        assert_eq!(l.request(b"GET  /x HTTP/1.1\r\n\r\n", &mut sc).path, b"");
        assert_eq!(l.request(b"GET /a?b HTTP/1.1", &mut sc).path, b"/a");
        assert_eq!(response_class(b"HTTP/1.1 404 Not Found"), Some(b'4'));
        assert_eq!(response_class(b"HTTP/1.1"), Some(0));
    }
}
