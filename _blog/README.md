# Blog factory

Write a markdown file, run one command, commit. The generator writes the HTML,
the SEO tags, the structured data and the sitemap.

## Add a post

1. Create `_blog/posts/<slug>.md`. The file name becomes the URL:
   `_blog/posts/my-post.md` is published at `https://redteamleaders.com/blog/my-post/`.

2. Start the file with the front matter block:

```
---
title: The headline, also used as the HTML title tag
slug: my-post
date: 2026-12-13
category: Vulnerability analysis
excerpt: One or two sentences. Shown on the blog index and under the title.
seo_title: Optional. Under 42 characters so it fits with " | Red Team Leaders".
seo_description: Optional. One complete sentence or two, 140 to 155 characters.
dek: The standfirst under the headline. Markdown inline formatting works here.
keywords: comma, separated, keywords
takeaways:
  - One bullet for the key takeaways box at the top.
  - Three to five of these works best.
courses:
  - bb112222-ef25-4aa3-9f92-226505b4258d
sources:
  - Label of the source | https://example.com/advisory
faq:
  - The question? || The answer, which also becomes FAQ structured data.
---
```

Only `title`, `date`, `category`, `excerpt` and `dek` are required. The rest are optional.

Google truncates titles past about 60 characters and descriptions past about
155. The build enforces both: it derives a short title from the part before the
first colon and trims the description on a sentence boundary. Set `seo_title`
and `seo_description` whenever the derived version loses the keyword someone
would actually search for, which is most of the time for a named vulnerability.

`courses` takes course or exam ids from `_blog/courses.txt`. Each id becomes a
card in the "Train on this" block at the end of the post, with the real course
title and description, linking to courses.redteamleaders.com.

3. Write the body in markdown below the closing `---`.

4. Build and check what changed:

```
python3 _blog/build.py
```

5. Commit the generated files along with the markdown source:
   `blog/`, `sitemap-blog.xml` and `_blog/posts/<slug>.md`.

## Supported markdown

Headings `##` and `###` (h2 headings become the table of contents), paragraphs,
`- ` and `1. ` lists, fenced code blocks with an optional language label,
`> ` blockquotes which render as a callout box, tables, `**bold**`, `*italic*`,
`` `code` ``, `[links](url)` and `---` horizontal rules.

A fenced block labelled `mermaid` renders as a diagram instead of as code:

```
​```mermaid
flowchart LR
  A[Unauthenticated request] --> B[Auth bypass]
  B --> C[Admin session]
```​
```

Mermaid is loaded from a CDN and only on pages that actually contain a diagram.
Use it for the exploitation chain and the blast radius. Keep node labels short,
because the diagram has to stay readable on a phone.

Internal links such as `/blog/other-post/` are kept in the same tab. External
links open in a new tab automatically.

## What the generator produces

```
blog/index.html             the index, newest post first
blog/<slug>/index.html      one page per post
sitemap-blog.xml            every post, referenced from sitemap.xml
```

Each post page gets a canonical URL, Open Graph and Twitter tags, BlogPosting
and BreadcrumbList structured data, plus FAQPage structured data when the post
defines `faq`. Reading time is calculated from the body.

## After adding posts

`sitemap.xml` already references `sitemap-blog.xml`, so new posts are picked up
automatically on the next crawl. To speed it up, open Google Search Console,
submit `https://redteamleaders.com/sitemap-blog.xml` once, and use URL
inspection to request indexing of the new post.

## Updating the course list

`_blog/courses.txt` is a snapshot of the catalog in the format
`kind|id|title|description`, where kind is `courses`, `exams` or `bundles`.
Add a line when a new course is published so posts can link to it.
