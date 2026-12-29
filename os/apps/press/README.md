<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# press

Articles and their pages: may an article go online, at which hour, its page, the lists, the feed and the maps for search engines.

```rust
let article = Article::read(Folder::Blog, &file, &topics)?;           // a field too many or too few is an error
ready(&article, &approved, picture_is_there)?;                        // or every reason against it
let place = place(&article, &planned, now);                           // one a day; an attack that runs now goes first

let library = Library::new(articles.iter(), &topics, &moved, known)?; // of each article only what lists need
let html = fill(&template, &page(&article, &library, "/images/cards/a.png")?)?;
```

**The design is not in here.** A template is a finished page of the website with marks in it: `{{title}}`, and
`{{#tags}}…{{/tags}}` for each of several. Only this crate decides that a value is markup; everything else is escaped.

**The text of an article is written new** from a list of allowed elements and attributes. Every element is closed, everything else
becomes visible text, and links into our site lead straight to the page they mean. `ready` checks an article twice: as it was
written, and as readers will see it.

`rss`, `sitemap_articles`, `sitemap_guides`, `search_list` and `Library::moved` give the files beside the pages.

## Checked against the website of 29 December 2026

All 278 article pages that the website's own build writes, with a template made from one of them:

- 277 of 278 pages are the same outside the text of the article, but for two mistakes of the website: it counts one word too many
  on 94 pages, and escapes a heading twice in the list of contents on 4. On the last page it misses a question because a
  paragraph is not closed.
- Read as a browser reads it, the text is the same in 267. In the other 11 the website loses words such as `<interface>` in a
  command, or has empty paragraphs.
- All 303 list pages have the same address, and the search list and the addresses that lead on are the same.

One text at the limit of 256 KiB, made to take long, needs less than a second on the build host.

## What is missing

- The HTML of the lists, and the pages of guides and comparisons.
- The place where articles, their versions and their hours are kept: the app around this crate has to do that.
- The picture for sharing. It has to be there before the article goes online.
- Videos. No article has one.
