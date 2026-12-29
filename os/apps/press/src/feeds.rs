// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! What programs read: the feed, the maps for search engines and the list that the search page loads.

use crate::{escape, Folder, Library, SITE};
use alloc::format;
use alloc::string::String;
use serde_json::json;

const XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

/// `rss.xml`: the newest 50 articles.
pub fn rss(library: &Library) -> String {
    let title = "HookProbe Blog — Edge Security &amp; AI-Native IDS";
    let mut out = String::from(XML);
    let built = library.shown.first().filter(|_| library.articles > 0).map(|e| e.published.rfc822()).unwrap_or_default();
    out.push_str(&format!(
        r#"<rss version="2.0"
     xmlns:atom="http://www.w3.org/2005/Atom"
     xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>{title}</title>
    <link>{SITE}</link>
    <description>Security insights, tutorials, and updates from HookProbe. Local SOC, threat detection, and intrusion detection at the edge.</description>
    <language>en-us</language>
    <lastBuildDate>{built}</lastBuildDate>
    <atom:link href="{SITE}/rss.xml" rel="self" type="application/rss+xml" />
    <image>
      <url>{SITE}/images/hookprobe-logo-ink.svg</url>
      <title>{title}</title>
      <link>{SITE}</link>
    </image>
    <docs>https://www.rssboard.org/rss-specification</docs>
    <ttl>60</ttl>
"#
    ));
    for e in library.shown.iter().take(library.articles.min(50)) {
        let link = format!("{SITE}{}", e.path());
        let text = escape(e.excerpt.as_deref().unwrap_or(&e.title));
        out.push_str(&format!(
            "    <item>\n      <title>{}</title>\n      <link>{link}</link>\n      <guid isPermaLink=\"true\">{link}</guid>\n      \
             <pubDate>{}</pubDate>\n      <description>{text}</description>\n",
            escape(&e.title),
            e.published.rfc822()
        ));
        if let Some(author) = &e.author {
            out.push_str(&format!("      <author>{}</author>\n", escape(author)));
        }
        for t in &e.topics {
            out.push_str(&format!("      <category>{}</category>\n", escape(&t.name)));
        }
        if let Some(p) = &e.picture {
            out.push_str(&format!("      <enclosure url=\"{}\" type=\"image/jpeg\" length=\"0\" />\n", escape(p)));
        }
        out.push_str("    </item>\n");
    }
    out.push_str("  </channel>\n</rss>");
    out
}

fn address(path: &str, day: &str, often: &str, weight: &str, picture: &str) -> String {
    format!(
        "  <url>\n    <loc>{SITE}{path}</loc>\n    <lastmod>{day}</lastmod>\n    <changefreq>{often}</changefreq>\n    \
         <priority>{weight}</priority>{picture}\n  </url>\n"
    )
}

/// `sitemap-blog.xml`: every article that lists show.
pub fn sitemap_articles(library: &Library) -> String {
    let mut out = [XML, "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"\n        xmlns:image=\"http://www.google.com/schemas/sitemap-image/1.1\">\n"].concat();
    for e in library.shown.iter().take(library.articles) {
        let picture = e.picture.as_ref().map(|p| {
            format!("\n    <image:image>\n      <image:loc>{}</image:loc>\n      <image:title>{}</image:title>\n    </image:image>", escape(p), escape(&e.title))
        });
        out.push_str(&address(&e.path(), &e.updated.day(), "monthly", "0.8", &picture.unwrap_or_default()));
    }
    out.push_str("</urlset>");
    out
}

/// `sitemap-seo.xml`: the guides and the comparisons.
pub fn sitemap_guides(library: &Library) -> String {
    let mut out = [XML, "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n"].concat();
    for (folder, weight) in [(Folder::Compare, "0.8"), (Folder::Guide, "0.7")] {
        for e in library.shown.iter().filter(|e| e.folder == folder) {
            out.push_str(&address(&e.path(), &e.updated.day(), "weekly", weight, ""));
        }
    }
    out.push_str("</urlset>");
    out
}

/// `blog/search.json`: title, first lines, topic and date of every article.
pub fn search_list(library: &Library) -> String {
    let mut out = String::from("[");
    for (i, e) in library.shown.iter().take(library.articles).enumerate() {
        if i > 0 {
            out.push(',');
        }
        let topic = e.topics.first();
        let one = json!({
            "slug": e.slug, "title": e.title, "excerpt": e.excerpt.as_deref().unwrap_or(""), "at": e.published.iso(),
            "topic": topic.map_or("", |t| &t.slug), "name": topic.map_or("", |t| &t.name), "tags": e.tags.join(" "),
        });
        out.push_str(&format!("{one}"));
    }
    out.push(']');
    out
}
