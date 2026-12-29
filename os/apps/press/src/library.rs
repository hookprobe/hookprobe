// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! All articles at once, but only what lists need of each. The texts stay where they are.

use crate::markup::{safe, Links};
use crate::time::month;
use crate::{Article, Folder, Time, Topic, Topics, SITE};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// So many articles stand on one page of a list.
pub const PER_PAGE: usize = 12;

/// One article in the lists.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub folder: Folder,
    pub slug: String,
    pub title: String,
    pub excerpt: Option<String>,
    pub author: Option<String>,
    pub published: Time,
    pub updated: Time,
    pub topics: Vec<Topic>,
    pub tags: Vec<String>,
    pub picture: Option<String>,
    /// Which words it is about, by their place in [`Library::words`], and how often.
    about: Vec<(u16, u8)>,
}

impl Entry {
    pub(crate) fn path(&self) -> String {
        ["/", self.folder.name(), "/", &self.slug, "/"].concat()
    }
}

/// A list of articles with its address, `/blog/tag/zeek/`. Longer ones go on at `/blog/tag/zeek/page/2/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    pub path: String,
    pub name: String,
    /// Places in the library, the newest article first.
    pub(crate) of: Vec<usize>,
}

impl List {
    pub fn pages(&self) -> usize {
        self.of.len().div_ceil(PER_PAGE).max(1)
    }

    pub fn len(&self) -> usize {
        self.of.len()
    }

    pub fn is_empty(&self) -> bool {
        self.of.is_empty()
    }
}

/// An address leads to itself, over others. It names one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Circle(pub String);

/// What is known about all articles.
#[derive(Debug, Default)]
pub struct Library {
    /// Those that lists show, the newest first; then the guides, then the comparisons.
    pub(crate) shown: Vec<Entry>,
    pub(crate) articles: usize,
    written: BTreeSet<String>,
    /// Every address that leads to another one, in one step.
    pub moved: BTreeMap<String, String>,
    /// What search engines are told about an author besides the name: `jobTitle`, `sameAs`, `worksFor`.
    pub people: BTreeMap<String, serde_json::Map<String, serde_json::Value>>,
    topics: Vec<Topic>,
    words: Vec<String>,
    /// In how many texts each word stands.
    uses: Vec<u32>,
}

/// `Zero Day!` is `zero-day`.
pub fn words(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.truncate(out.trim_end_matches('-').len());
    out
}

/// The path of an address on our own site, with its final slash.
fn own_path(address: &str) -> Option<String> {
    let path = address.strip_prefix(SITE).unwrap_or(address);
    let path = path.split(['?', '#']).next().unwrap_or("").trim_end_matches('/');
    (path.is_empty() || path.starts_with('/')).then(|| format!("{path}/"))
}

fn tag_path(tag: &str) -> Option<String> {
    Some(words(tag)).filter(|w| !w.is_empty()).map(|w| format!("/blog/tag/{w}/"))
}

impl Library {
    /// `by_hand` are the addresses that somebody sent on, `known` those that search engines know. An article that leads to another
    /// one is in no list, and neither is one with `noindex`.
    pub fn new<'a>(
        all: impl Iterator<Item = &'a Article> + Clone,
        topics: &Topics,
        by_hand: &BTreeMap<String, String>,
        known: impl Iterator<Item = &'a str>,
    ) -> Result<Library, Circle> {
        let blog = || all.clone().filter(|a| a.folder == Folder::Blog);
        let mut next: BTreeMap<String, String> = BTreeMap::new();
        for a in blog() {
            if let Some(to) = a.canonical.as_deref().and_then(own_path).filter(|to| *to != a.path()) {
                next.insert(a.path(), to);
            }
        }
        let mut vocabulary: Vec<String> = blog().flat_map(|a| &a.tags).flat_map(|t| words(t).split('-').map(ToString::to_string).collect::<Vec<_>>()).collect();
        vocabulary.retain(|w| w.len() > 2 && !w.bytes().all(|b| b.is_ascii_digit()));
        vocabulary.sort_unstable();
        vocabulary.dedup();
        vocabulary.truncate(usize::from(u16::MAX));
        let mut library = Library { topics: topics.all.clone(), uses: alloc::vec![0; vocabulary.len()], words: vocabulary, ..Library::default() };
        library.written = blog().map(|a| a.slug.clone()).collect();
        for a in all.clone().filter(|a| !a.noindex && !next.contains_key(&a.path())) {
            let about = library.about(a);
            for (word, _) in &about {
                if let Some(n) = library.uses.get_mut(usize::from(*word)) {
                    *n += 1;
                }
            }
            library.shown.push(Entry {
                folder: a.folder,
                slug: a.slug.clone(),
                title: a.title.clone(),
                excerpt: a.excerpt.clone(),
                author: a.author.clone(),
                published: a.published,
                updated: a.updated,
                topics: a.topics.clone(),
                tags: a.tags.clone(),
                picture: a.picture.clone(),
                about,
            });
        }
        library.shown.sort_by(|a, b| (a.folder, b.published, &a.slug).cmp(&(b.folder, a.published, &b.slug)));
        library.articles = library.shown.iter().filter(|e| e.folder == Folder::Blog).count();

        // A topic or a tag without an article to show leads to the blog, and so does a page that a list no longer has.
        let long: BTreeMap<String, usize> = library.lists().into_iter().map(|l| (l.path.clone(), l.pages())).collect();
        for a in blog() {
            let topics = a.topics.iter().map(|t| format!("/blog/category/{}/", t.slug));
            for list in topics.chain(a.tags.iter().filter_map(|t| tag_path(t))).filter(|l| !long.contains_key(l)) {
                next.insert(list, "/blog/".into());
            }
        }
        for address in known {
            let Some((list, page)) = address.trim().trim_end_matches('/').rsplit_once("page/") else { continue };
            if list.starts_with("/blog/") && page.parse::<usize>().is_ok_and(|p| p > long.get(list).copied().unwrap_or(1)) {
                next.insert(format!("{list}page/{page}/"), list.into());
            }
        }
        next.extend(by_hand.iter().map(|(from, to)| (from.clone(), to.clone())));
        for from in next.keys() {
            let mut to = from;
            let mut steps = 0;
            while let Some(further) = next.get(to) {
                steps += 1;
                if steps > 10 {
                    return Err(Circle(from.clone()));
                }
                to = further;
            }
            library.moved.insert(from.clone(), to.clone());
        }
        Ok(library)
    }

    /// The text of an article as it may stand in a page.
    pub fn safe(&self, a: &Article) -> String {
        safe(&a.content, &Links { written: &|slug| self.written.contains(slug), moved: &self.moved })
    }

    /// Every list there is: the blog, the topics, the tags with the most used first, the years and the months.
    pub fn lists(&self) -> Vec<List> {
        let blog = || self.shown.iter().take(self.articles).enumerate();
        let list = |path: String, name: &str, of: Vec<usize>| List { path, name: name.into(), of };
        let mut out = alloc::vec![list("/blog/".into(), "Blog", (0..self.articles).collect())];
        for t in &self.topics {
            let of: Vec<usize> = blog().filter(|(_, a)| a.topics.iter().any(|x| x.slug == t.slug)).map(|(i, _)| i).collect();
            if !of.is_empty() {
                out.push(list(format!("/blog/category/{}/", t.slug), &t.name, of));
            }
        }
        out.extend(self.tags());
        let mut dates: BTreeMap<(i64, i64), Vec<usize>> = BTreeMap::new();
        for (i, a) in blog() {
            let (year, month, _) = a.published.date();
            for key in [(year, 0), (year, month)] {
                dates.entry(key).or_default().push(i);
            }
        }
        for ((year, m), of) in dates.into_iter().rev() {
            out.push(match m {
                0 => list(format!("/blog/archive/{year}/"), &format!("{year}"), of),
                m => list(format!("/blog/archive/{year}/{m:02}/"), &format!("{} {year}", month(m)), of),
            });
        }
        out
    }

    /// Two ways to write a tag are one tag. It is called what most articles call it.
    fn tags(&self) -> Vec<List> {
        type Uses<'a> = (Vec<(&'a str, usize)>, Vec<usize>);
        let mut tags: BTreeMap<String, Uses> = BTreeMap::new();
        for (i, a) in self.shown.iter().take(self.articles).enumerate() {
            for tag in &a.tags {
                let Some(path) = tag_path(tag) else { continue };
                let (names, of) = tags.entry(path).or_default();
                match names.iter_mut().find(|(n, _)| n == tag) {
                    Some((_, n)) => *n += 1,
                    None => names.push((tag, 1)),
                }
                if of.last() != Some(&i) {
                    of.push(i);
                }
            }
        }
        let mut out: Vec<List> = Vec::with_capacity(tags.len());
        for (path, (names, of)) in tags {
            // of two names used as often, the first
            let name = names.iter().rev().max_by_key(|(_, n)| *n).map_or("", |(name, _)| name);
            out.push(List { path, name: name.into(), of });
        }
        out.sort_by_cached_key(|l| (usize::MAX - l.of.len(), l.name.to_lowercase()));
        out
    }

    /// The tags of an article: address and name, each once. Without those that no list shows.
    pub(crate) fn tags_of(&self, a: &Article) -> Vec<(String, String)> {
        let lists = self.tags();
        let mut out: Vec<(String, String)> = Vec::new();
        for path in a.tags.iter().filter_map(|t| tag_path(t)) {
            if let Some(l) = lists.iter().find(|l| l.path == path).filter(|_| out.iter().all(|(p, _)| *p != path)) {
                out.push((path, l.name.clone()));
            }
        }
        out
    }

    /// Only words that somebody chose as a tag say what a text is about: "zeek" does, "run" does not. In a title they count twice.
    fn about(&self, a: &Article) -> Vec<(u16, u8)> {
        let mut out: BTreeMap<u16, u8> = BTreeMap::new();
        for s in [&a.title, &a.title].into_iter().chain(&a.tags).chain(&a.keywords) {
            for w in words(s).split('-') {
                if let Some(at) = self.words.binary_search_by(|x| x.as_str().cmp(w)).ok().and_then(|at| u16::try_from(at).ok()) {
                    let n = out.entry(at).or_default();
                    *n = n.saturating_add(1);
                }
            }
        }
        out.into_iter().collect()
    }

    /// The four that share the most words with this one: address and title. A rare word such as "zeek" says more than "security".
    pub fn related(&self, a: &Article) -> Vec<(String, &str)> {
        let own: BTreeMap<u16, u8> = self.about(a).into_iter().collect();
        let near = |e: &Entry| -> u128 {
            let sum = e.about.iter().map(|(w, n)| {
                let rare = log2(self.shown.len(), self.uses.get(usize::from(*w)).copied().unwrap_or(1));
                u128::from((*n).min(own.get(w).copied().unwrap_or(0))) * rare * rare
            });
            // what counts is sum / sqrt(words): its square, without fractions
            let sum = sum.sum::<u128>() >> 8;
            sum * sum / e.about.len().max(1) as u128
        };
        let mut all: Vec<(u128, &Entry)> = self.shown.iter().filter(|e| e.slug != a.slug).map(|e| (near(e), e)).collect();
        all.sort_by_key(|x| core::cmp::Reverse(x.0));
        all.into_iter().take(4).map(|(_, e)| (e.path(), e.title.as_str())).collect()
    }
}

/// The logarithm of `all / uses` to the base 2, times 65,536. 0 when `uses` is not smaller.
fn log2(all: usize, uses: u32) -> u128 {
    let mut x = ((all as u128) << 32) / u128::from(uses.max(1));
    let mut out = 0;
    while x >= 2 << 32 {
        x >>= 1;
        out += 1 << 16;
    }
    for bit in (0..16).rev() {
        x = (x * x) >> 32;
        if x >= 2 << 32 {
            x >>= 1;
            out |= 1 << bit;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn log2() {
        let near = |all: usize, uses: u32| {
            let want = (all as f64 / f64::from(uses)).log2() * 65_536.0;
            let got = super::log2(all, uses) as f64;
            assert!((want - got).abs() < 2.0, "{all}/{uses}: {got} and not {want}");
        };
        (1..400).for_each(|uses| near(400, uses));
        near(1_000_000, 3);
        assert_eq!([super::log2(5, 5), super::log2(5, 6), super::log2(0, 0), super::log2(8, 1)], [0, 0, 0, 3 << 16]);
    }
}
