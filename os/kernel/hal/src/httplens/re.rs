// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A small regular-expression engine for the HTTP lens (Neuro doc 97, v5), written for the patterns of
//! `tools/neuro-research/lab/http_rules*.py` so they can be carried over **unchanged**.
//!
//! It is a Pike VM (an NFA simulation): time linear in the text times the program, no backtracking, so a hostile
//! request cannot make it run long. It answers one question, "is there a match", which is all the rules ask.
//!
//! Syntax and meaning follow Python's `re` for a `bytes` pattern compiled with `re.I` and without `re.S` / `re.M`:
//! - literals and the escapes `\. \$ \{ ...` (any escaped punctuation is itself), `\r \n \t`;
//! - `.` = any byte but `\n` (no DOTALL);
//! - classes `[...]` / `[^...]` with ranges and `\s \S \w \W \d \D` inside;
//! - `\s` = ` \t\n\r\x0b\x0c`, `\w` = `[A-Za-z0-9_]`, `\d` = `[0-9]`, `\b` / `\B` on ASCII word characters;
//! - `^` = start of text only, `$` = end of text or just before a final `\n`;
//! - groups `( )`, `(?: )`, a negative lookahead `(?! )`, alternation `|`, `* + ?`;
//! - a lazy `*? +? ??` is accepted and treated as greedy: for "is there a match" the two are the same;
//! - case folding is ASCII only (Python folds only ASCII in a bytes pattern).
//!
//! Not supported (not used by the rules, refused at compile time): counted repeats `{m,n}`, back-references,
//! lookbehind, positive lookahead, flags groups.

/// Most instructions one pattern may compile to.
pub const MAXI: usize = 640;
/// Most distinct classes in one pattern.
pub const MAXC: usize = 24;
const MAXN: usize = 1024; // AST nodes while compiling

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Inst {
    Byte(u8),  // the byte, lower-cased; compared with the lower-cased input
    Class(u8), // index into `classes`
    Any,       // any byte but '\n'
    Split(u16, u16),
    Jmp(u16),
    Bol,
    Eol,
    WordB,
    NotWordB,
    /// zero-width: continue at pc + 1 only if the sub-program starting at `.0` does NOT match here (anchored)
    NegLook(u16),
    Match,
}

#[derive(Clone, Copy)]
enum Node {
    Empty,
    Lit(u8),
    Class(u8),
    Any,
    Bol,
    Eol,
    WordB,
    NotWordB,
    Cat(u16, u16),
    Alt(u16, u16),
    Star(u16),
    Plus(u16),
    Quest(u16),
    NegLook(u16),
}

/// Why a pattern did not compile.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Syntax(usize),
    Unsupported(usize),
    TooBig,
}

/// A compiled pattern.
pub struct Re {
    prog: [Inst; MAXI],
    n: u16,
    classes: [[u32; 8]; MAXC],
}

fn lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

/// `\w` in a bytes pattern.
pub fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// `\s` in a bytes pattern.
pub fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

struct Parser<'a> {
    p: &'a [u8],
    i: usize,
    nodes: [Node; MAXN],
    nn: usize,
    classes: [[u32; 8]; MAXC],
    nc: usize,
}

fn set(c: &mut [u32; 8], b: u8) {
    c[(b >> 5) as usize] |= 1 << (b & 31);
}

fn has(c: &[u32; 8], b: u8) -> bool {
    c[(b >> 5) as usize] & (1 << (b & 31)) != 0
}

impl<'a> Parser<'a> {
    fn node(&mut self, n: Node) -> Result<u16, Error> {
        if self.nn >= MAXN {
            return Err(Error::TooBig);
        }
        self.nodes[self.nn] = n;
        self.nn += 1;
        Ok((self.nn - 1) as u16)
    }

    fn class(&mut self, c: [u32; 8]) -> Result<u8, Error> {
        for k in 0..self.nc {
            if self.classes[k] == c {
                return Ok(k as u8);
            }
        }
        if self.nc >= MAXC {
            return Err(Error::TooBig);
        }
        self.classes[self.nc] = c;
        self.nc += 1;
        Ok((self.nc - 1) as u8)
    }

    fn peek(&self) -> Option<u8> {
        self.p.get(self.i).copied()
    }

    fn alt(&mut self) -> Result<u16, Error> {
        let mut a = self.cat()?;
        while self.peek() == Some(b'|') {
            self.i += 1;
            let b = self.cat()?;
            a = self.node(Node::Alt(a, b))?;
        }
        Ok(a)
    }

    fn cat(&mut self) -> Result<u16, Error> {
        let mut a: Option<u16> = None;
        while let Some(c) = self.peek() {
            if c == b'|' || c == b')' {
                break;
            }
            let b = self.repeat()?;
            a = Some(match a {
                None => b,
                Some(x) => self.node(Node::Cat(x, b))?,
            });
        }
        match a {
            Some(x) => Ok(x),
            None => self.node(Node::Empty),
        }
    }

    fn repeat(&mut self) -> Result<u16, Error> {
        let mut a = self.atom()?;
        loop {
            let q = match self.peek() {
                Some(b'*') => Node::Star(a),
                Some(b'+') => Node::Plus(a),
                Some(b'?') => Node::Quest(a),
                Some(b'{') => return Err(Error::Unsupported(self.i)),
                _ => break,
            };
            self.i += 1;
            a = self.node(q)?;
            if self.peek() == Some(b'?') {
                self.i += 1; // lazy: the same language, so the same answer to "is there a match"
            }
        }
        Ok(a)
    }

    fn esc_class(c: u8) -> Option<[u32; 8]> {
        let mut s = [0u32; 8];
        let (f, neg): (fn(u8) -> bool, bool) = match c {
            b's' => (is_space, false),
            b'S' => (is_space, true),
            b'w' => (is_word, false),
            b'W' => (is_word, true),
            b'd' => (|b: u8| b.is_ascii_digit(), false),
            b'D' => (|b: u8| b.is_ascii_digit(), true),
            _ => return None,
        };
        for b in 0..=255u8 {
            if f(b) != neg {
                set(&mut s, b);
            }
        }
        Some(s)
    }

    fn esc_byte(c: u8) -> u8 {
        match c {
            b'r' => b'\r',
            b'n' => b'\n',
            b't' => b'\t',
            x => x,
        }
    }

    fn atom(&mut self) -> Result<u16, Error> {
        let at = self.i;
        let c = self.peek().ok_or(Error::Syntax(at))?;
        self.i += 1;
        match c {
            b'(' => {
                let mut neg = false;
                if self.peek() == Some(b'?') {
                    match self.p.get(self.i + 1) {
                        Some(b':') => self.i += 2,
                        Some(b'!') => {
                            self.i += 2;
                            neg = true;
                        }
                        _ => return Err(Error::Unsupported(at)),
                    }
                }
                let a = self.alt()?;
                if self.peek() != Some(b')') {
                    return Err(Error::Syntax(self.i));
                }
                self.i += 1;
                if neg {
                    self.node(Node::NegLook(a))
                } else {
                    Ok(a)
                }
            }
            b'[' => self.bracket(),
            b'.' => self.node(Node::Any),
            b'^' => self.node(Node::Bol),
            b'$' => self.node(Node::Eol),
            b'*' | b'+' | b'?' | b')' => Err(Error::Syntax(at)),
            b'{' => Err(Error::Unsupported(at)),
            b'\\' => {
                let e = self.peek().ok_or(Error::Syntax(at))?;
                self.i += 1;
                if let Some(cl) = Self::esc_class(e) {
                    let k = self.class(cl)?;
                    return self.node(Node::Class(k));
                }
                match e {
                    b'b' => self.node(Node::WordB),
                    b'B' => self.node(Node::NotWordB),
                    b'0'..=b'9' | b'A' | b'Z' | b'z' | b'G' | b'x' | b'u' | b'U' | b'N' => Err(Error::Unsupported(at)),
                    _ => self.lit(Self::esc_byte(e)),
                }
            }
            x => self.lit(x),
        }
    }

    fn lit(&mut self, b: u8) -> Result<u16, Error> {
        self.node(Node::Lit(lower(b)))
    }

    fn bracket(&mut self) -> Result<u16, Error> {
        let mut s = [0u32; 8];
        let neg = if self.peek() == Some(b'^') {
            self.i += 1;
            true
        } else {
            false
        };
        let mut first = true;
        loop {
            let at = self.i;
            let c = self.peek().ok_or(Error::Syntax(at))?;
            self.i += 1;
            if c == b']' && !first {
                break;
            }
            first = false;
            let lo = if c == b'\\' {
                let e = self.peek().ok_or(Error::Syntax(at))?;
                self.i += 1;
                if let Some(cl) = Self::esc_class(e) {
                    for k in 0..8 {
                        s[k] |= cl[k];
                    }
                    continue;
                }
                if e.is_ascii_alphanumeric() && !matches!(e, b'r' | b'n' | b't') {
                    return Err(Error::Unsupported(at));
                }
                Self::esc_byte(e)
            } else {
                c
            };
            // a range a-z (a '-' before ']' is a literal)
            if self.peek() == Some(b'-') && self.p.get(self.i + 1).is_some_and(|&n| n != b']') {
                self.i += 1;
                let hi0 = self.peek().ok_or(Error::Syntax(self.i))?;
                self.i += 1;
                let hi = if hi0 == b'\\' {
                    let e = self.peek().ok_or(Error::Syntax(self.i))?;
                    self.i += 1;
                    Self::esc_byte(e)
                } else {
                    hi0
                };
                if hi < lo {
                    return Err(Error::Syntax(at));
                }
                for b in lo..=hi {
                    set(&mut s, b);
                }
            } else {
                set(&mut s, lo);
            }
        }
        // re.I: a class holds both cases of every letter it holds
        for b in b'a'..=b'z' {
            let u = b.to_ascii_uppercase();
            if has(&s, b) || has(&s, u) {
                set(&mut s, b);
                set(&mut s, u);
            }
        }
        if neg {
            for w in s.iter_mut() {
                *w = !*w;
            }
        }
        let k = self.class(s)?;
        self.node(Node::Class(k))
    }
}

struct Emit<'a> {
    nodes: &'a [Node],
    prog: [Inst; MAXI],
    n: usize,
}

impl Emit<'_> {
    fn push(&mut self, i: Inst) -> Result<usize, Error> {
        if self.n >= MAXI {
            return Err(Error::TooBig);
        }
        self.prog[self.n] = i;
        self.n += 1;
        Ok(self.n - 1)
    }

    fn emit(&mut self, id: u16) -> Result<(), Error> {
        match self.nodes[id as usize] {
            Node::Empty => {}
            Node::Lit(b) => {
                self.push(Inst::Byte(b))?;
            }
            Node::Class(k) => {
                self.push(Inst::Class(k))?;
            }
            Node::Any => {
                self.push(Inst::Any)?;
            }
            Node::Bol => {
                self.push(Inst::Bol)?;
            }
            Node::Eol => {
                self.push(Inst::Eol)?;
            }
            Node::WordB => {
                self.push(Inst::WordB)?;
            }
            Node::NotWordB => {
                self.push(Inst::NotWordB)?;
            }
            Node::Cat(a, b) => {
                self.emit(a)?;
                self.emit(b)?;
            }
            Node::Alt(a, b) => {
                let s = self.push(Inst::Split(0, 0))?;
                self.emit(a)?;
                let j = self.push(Inst::Jmp(0))?;
                let l2 = self.n;
                self.emit(b)?;
                self.prog[s] = Inst::Split((s + 1) as u16, l2 as u16);
                self.prog[j] = Inst::Jmp(self.n as u16);
            }
            Node::Star(a) => {
                let s = self.push(Inst::Split(0, 0))?;
                self.emit(a)?;
                self.push(Inst::Jmp(s as u16))?;
                self.prog[s] = Inst::Split((s + 1) as u16, self.n as u16);
            }
            Node::Plus(a) => {
                let l1 = self.n;
                self.emit(a)?;
                let s = self.push(Inst::Split(0, 0))?;
                self.prog[s] = Inst::Split(l1 as u16, (s + 1) as u16);
            }
            Node::Quest(a) => {
                let s = self.push(Inst::Split(0, 0))?;
                self.emit(a)?;
                self.prog[s] = Inst::Split((s + 1) as u16, self.n as u16);
            }
            Node::NegLook(a) => {
                let l = self.push(Inst::NegLook(0))?;
                let j = self.push(Inst::Jmp(0))?;
                let sub = self.n;
                self.emit(a)?;
                self.push(Inst::Match)?;
                self.prog[l] = Inst::NegLook(sub as u16);
                self.prog[j] = Inst::Jmp(self.n as u16);
            }
        }
        Ok(())
    }
}

/// Thread lists for one run of the VM (a sparse set per step).
struct Lists {
    a: [u16; MAXI],
    an: usize,
    b: [u16; MAXI],
    bn: usize,
    mark: [u32; MAXI],
    gen: u32,
    stack: [u16; MAXI],
}

impl Re {
    /// Compile `pat` (Python `re` syntax, the subset above) as if with `re.I`.
    pub fn new(pat: &[u8]) -> Result<Re, Error> {
        let mut p = Parser { p: pat, i: 0, nodes: [Node::Empty; MAXN], nn: 0, classes: [[0; 8]; MAXC], nc: 0 };
        let root = p.alt()?;
        if p.i != pat.len() {
            return Err(Error::Syntax(p.i));
        }
        let mut e = Emit { nodes: &p.nodes[..p.nn], prog: [Inst::Match; MAXI], n: 0 };
        e.emit(root)?;
        e.push(Inst::Match)?;
        Ok(Re { prog: e.prog, n: e.n as u16, classes: p.classes })
    }

    /// Instructions in the program (for the size check in the tests).
    pub fn len(&self) -> usize {
        self.n as usize
    }

    /// Never empty: every program ends in `Match`.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Python `re.search(pat, s) is not None`.
    pub fn search(&self, s: &[u8]) -> bool {
        self.run(s, 0, 0, false)
    }

    /// Python `re.match(pat, s) is not None` (anchored at the start, not at the end).
    pub fn is_match_start(&self, s: &[u8]) -> bool {
        self.run(s, 0, 0, true)
    }

    fn assert_ok(&self, inst: Inst, s: &[u8], i: usize) -> Option<bool> {
        let word_before = i > 0 && is_word(s[i - 1]);
        let word_after = i < s.len() && is_word(s[i]);
        match inst {
            Inst::Bol => Some(i == 0),
            Inst::Eol => Some(i == s.len() || (i + 1 == s.len() && s[i] == b'\n')),
            Inst::WordB => Some(word_before != word_after),
            Inst::NotWordB => Some(word_before == word_after),
            Inst::NegLook(sub) => Some(!self.run(s, i, sub, true)),
            _ => None,
        }
    }

    /// Add `pc` (and everything reachable from it without consuming a byte) to list `which` at text position `i`.
    fn add(&self, l: &mut Lists, which: bool, pc0: u16, s: &[u8], i: usize) {
        let mut sp = 0usize;
        l.stack[sp] = pc0;
        sp += 1;
        while sp > 0 {
            sp -= 1;
            let pc = l.stack[sp] as usize;
            if l.mark[pc] == l.gen {
                continue;
            }
            l.mark[pc] = l.gen;
            match self.prog[pc] {
                Inst::Jmp(x) => {
                    l.stack[sp] = x;
                    sp += 1;
                }
                Inst::Split(x, y) => {
                    // y first onto the stack so x is explored first (order does not change the answer)
                    l.stack[sp] = y;
                    l.stack[sp + 1] = x;
                    sp += 2;
                }
                inst @ (Inst::Bol | Inst::Eol | Inst::WordB | Inst::NotWordB | Inst::NegLook(_)) => {
                    if self.assert_ok(inst, s, i) == Some(true) {
                        let next = match inst {
                            Inst::NegLook(_) => pc + 1, // pc + 1 is the Jmp over the sub-program
                            _ => pc + 1,
                        };
                        l.stack[sp] = next as u16;
                        sp += 1;
                    }
                }
                _ => {
                    if which {
                        l.b[l.bn] = pc as u16;
                        l.bn += 1;
                    } else {
                        l.a[l.an] = pc as u16;
                        l.an += 1;
                    }
                }
            }
        }
    }

    fn class_has(&self, k: u8, b: u8) -> bool {
        has(&self.classes[k as usize], b)
    }

    /// Run from text position `start` and program counter `pc0`; `anchored` = only a match starting at `start`.
    fn run(&self, s: &[u8], start: usize, pc0: u16, anchored: bool) -> bool {
        let mut l = Lists { a: [0; MAXI], an: 0, b: [0; MAXI], bn: 0, mark: [0; MAXI], gen: 1, stack: [0; MAXI] };
        // clist = a; nlist = b; the generation mark is per step (one step = one text position)
        self.add(&mut l, false, pc0, s, start);
        let mut i = start;
        loop {
            // a Match among the current threads: done (all threads are at text position i)
            for t in 0..l.an {
                if self.prog[l.a[t] as usize] == Inst::Match {
                    return true;
                }
            }
            if i >= s.len() {
                return false;
            }
            l.gen += 1;
            l.bn = 0;
            let c = s[i];
            let lc = lower(c);
            for t in 0..l.an {
                let pc = l.a[t] as usize;
                let ok = match self.prog[pc] {
                    Inst::Byte(b) => lc == b,
                    Inst::Class(k) => self.class_has(k, c),
                    Inst::Any => c != b'\n',
                    _ => false,
                };
                if ok {
                    self.add(&mut l, true, (pc + 1) as u16, s, i + 1);
                }
            }
            i += 1;
            if !anchored {
                self.add(&mut l, true, pc0, s, i);
            }
            core::mem::swap(&mut l.a, &mut l.b);
            l.an = l.bn;
            if l.an == 0 && anchored {
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(p: &str, t: &str) -> bool {
        Re::new(p.as_bytes()).unwrap().search(t.as_bytes())
    }

    #[test]
    fn basics() {
        assert!(s("abc", "xxABCxx"));
        assert!(!s("abc", "ab c"));
        assert!(s("a.c", "abc"));
        assert!(!s("a.c", "a\nc"));
        assert!(s("[^>]c", "\nc"));
        assert!(s("^/x", "/xy"));
        assert!(!s("^/x", "a/x"));
        assert!(s("bak$", "a.bak"));
        assert!(s("bak$", "a.bak\n"));
        assert!(!s("bak$", "a.bak\n\n"));
        assert!(s("\\bid\\b", "x id y"));
        assert!(!s("\\bid\\b", "identity"));
        assert!(s("(ba)?sh", "sh"));
        assert!(s("u(\\s|\\+)+s", "u + +s"));
        assert!(!s("u(\\s|\\+)+s", "us"));
        assert!(s("/\\*.*?\\*/", "/* x */"));
        assert!(!s("/\\*.*?\\*/", "/* x \n */"));
    }

    #[test]
    fn neglook() {
        let p = "[;|`]\\s*(id|sh)(?![\\w=-])";
        assert!(s(p, "; id"));
        assert!(s(p, "; id "));
        assert!(!s(p, "; identity"));
        assert!(!s(p, ";id=1"));
        assert!(!s(p, ";id-x"));
        assert!(s(p, ";sh;"));
    }

    #[test]
    fn classes_fold() {
        assert!(s("[a-z]+x", "ABCX"));
        assert!(!s("[^a]", "A"));
        assert!(s("[\\w.+-]*json", "vnd.api+json"));
        assert!(s("[\\s/\\\"']on", "\"on"));
    }

    #[test]
    fn refuses_unsupported() {
        assert!(matches!(Re::new(b"a{2}"), Err(Error::Unsupported(_))));
        assert!(matches!(Re::new(b"(?=a)"), Err(Error::Unsupported(_))));
        assert!(matches!(Re::new(b"\\1"), Err(Error::Unsupported(_))));
        assert!(matches!(Re::new(b"(a"), Err(Error::Syntax(_))));
    }
}
