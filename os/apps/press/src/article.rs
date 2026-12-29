// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! One article, guide or comparison, as the files in `content/` have it.

use crate::Time;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::{Map, Value};

/// Where a text lives. It is the first part of its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Folder {
    Blog,
    Guide,
    Compare,
}

impl Folder {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Folder::Blog => "blog",
            Folder::Guide => "s",
            Folder::Compare => "compare",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topic {
    pub slug: String,
    pub name: String,
}

/// The topics there are, and the articles that somebody sorted by hand.
#[derive(Debug, Clone, Default)]
pub struct Topics {
    pub all: Vec<Topic>,
    /// Address of the article, address of the topic.
    pub sorted: BTreeMap<String, String>,
}

impl Topics {
    fn of(&self, slug: &str) -> Option<&Topic> {
        let about_a_flaw = slug.starts_with("cve-") || slug.contains("-cve-");
        let topic = self.sorted.get(slug).map(String::as_str).or(about_a_flaw.then_some("security"))?;
        self.all.iter().find(|t| t.slug == topic)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Article {
    pub folder: Folder,
    /// The last part of its address: small letters, digits and single `-`.
    pub slug: String,
    pub title: String,
    pub meta_title: Option<String>,
    pub excerpt: Option<String>,
    pub meta_description: Option<String>,
    /// As it was written. Only [`crate::safe`] makes it fit for a page.
    pub content: String,
    pub author: Option<String>,
    pub published: Time,
    pub updated: Time,
    pub noindex: bool,
    /// The address of the article that this one leads to.
    pub canonical: Option<String>,
    pub topics: Vec<Topic>,
    pub tags: Vec<String>,
    /// Of guides and comparisons.
    pub keywords: Vec<String>,
    /// The picture in feeds and maps, and its words.
    pub picture: Option<String>,
    pub picture_alt: Option<String>,
    /// The picture for sharing, when a person chose one.
    pub share: Option<String>,
}

/// The article cannot be used. It names the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BadArticle {
    Json,
    /// It is not there.
    Missing(&'static str),
    /// It does not have the form it should.
    Form(&'static str),
    /// Nobody knows this field. Somebody may have put something into it that matters.
    Unknown(String),
}

/// The longest text. The longest article that is online has a tenth of it.
const LONGEST: usize = 256 * 1024;

/// What is read, in no order, and what is known and not used here.
const BLOG: &[&str] = &["excerpt", "author", "noindex", "canonical_url", "categories", "tags", "featured_image", "featured_image_alt", "og_image"];
const BLOG_UNUSED: &[&str] = &["image", "is_featured", "meta_keywords", "video"];
const BOTH: &[&str] = &["slug", "title", "meta_title", "meta_description", "content", "published_at", "updated_at"];
const GUIDE: &[&str] = &["target_keywords"];
const GUIDE_UNUSED: &[&str] = &["schema_markup", "template_type"];

impl Article {
    /// Reads one file. A field too many or too few is an error.
    pub fn read(folder: Folder, json: &[u8], topics: &Topics) -> Result<Article, BadArticle> {
        let all: Map<String, Value> = serde_json::from_slice(json).map_err(|_| BadArticle::Json)?;
        let (own, unused) = if folder == Folder::Blog { (BLOG, BLOG_UNUSED) } else { (GUIDE, GUIDE_UNUSED) };
        if let Some(name) = all.keys().find(|k| ![BOTH, own, unused].iter().any(|l| l.contains(&k.as_str()))) {
            return Err(BadArticle::Unknown(name.clone()));
        }
        if let Some(name) = BOTH.iter().chain(own).chain(unused).find(|k| !all.contains_key(**k)) {
            return Err(BadArticle::Missing(name));
        }
        let get = |name: &'static str| all.get(name).unwrap_or(&Value::Null);
        let may = |name: &'static str| match get(name) {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s.clone()).filter(|s| !s.is_empty())),
            _ => Err(BadArticle::Form(name)),
        };
        let must = |name: &'static str| may(name)?.ok_or(BadArticle::Form(name));
        let time = |name: &'static str| get(name).as_str().and_then(Time::read).ok_or(BadArticle::Form(name));
        let strings = |name: &'static str| match get(name) {
            Value::Null => Ok(Vec::new()),
            Value::Array(a) => a.iter().map(|v| v.as_str().map(ToString::to_string).ok_or(BadArticle::Form(name))).collect(),
            _ => Err(BadArticle::Form(name)),
        };
        let link = |name: &'static str| match may(name)? {
            Some(s) if !s.starts_with("https://") => Err(BadArticle::Form(name)),
            s => Ok(s),
        };
        let slug = must("slug")?;
        if !good_slug(&slug) {
            return Err(BadArticle::Form("slug"));
        }
        let content = must("content")?;
        if content.len() > LONGEST {
            return Err(BadArticle::Form("content"));
        }
        let mut article = Article {
            folder,
            title: must("title")?,
            meta_title: may("meta_title")?,
            excerpt: None,
            meta_description: may("meta_description")?,
            content,
            author: None,
            published: time("published_at")?,
            updated: time("updated_at")?,
            noindex: false,
            canonical: None,
            topics: Vec::new(),
            tags: Vec::new(),
            keywords: Vec::new(),
            picture: None,
            picture_alt: None,
            share: None,
            slug,
        };
        if folder == Folder::Blog {
            article.excerpt = may("excerpt")?;
            article.author = may("author")?;
            article.noindex = get("noindex").as_bool().ok_or(BadArticle::Form("noindex"))?;
            article.canonical = may("canonical_url")?;
            article.tags = strings("tags")?;
            article.picture = link("featured_image")?;
            article.picture_alt = may("featured_image_alt")?;
            article.share = link("og_image")?;
            for c in get("categories").as_array().ok_or(BadArticle::Form("categories"))? {
                let part = |k: &str| c.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(ToString::to_string).ok_or(BadArticle::Form("categories"));
                let topic = Topic { slug: part("slug")?, name: part("name")? };
                if !good_slug(&topic.slug) {
                    return Err(BadArticle::Form("categories"));
                }
                article.topics.push(topic);
            }
            if article.topics.is_empty() {
                article.topics.extend(topics.of(&article.slug).cloned());
            }
        } else {
            article.keywords = strings("target_keywords")?;
        }
        Ok(article)
    }

    /// `/blog/some-article/`
    pub fn path(&self) -> String {
        ["/", self.folder.name(), "/", &self.slug, "/"].concat()
    }
}

/// Parts of small letters and digits with one `-` between them.
pub(crate) fn good_slug(s: &str) -> bool {
    s.split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}
