#!/usr/bin/env python3
"""
Red Team Leaders blog builder.

Reads the markdown files in _blog/posts/ and writes:
  blog/index.html             the blog index
  blog/<slug>/index.html      one page per post
  sitemap-blog.xml            the sitemap for every post

Run it from the repository root:
  python3 _blog/build.py

No dependencies beyond the Python standard library.
See _blog/README.md for the front matter fields.
"""

import html
import json
import os
import re
import sys
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSTS_DIR = os.path.join(ROOT, "_blog", "posts")
BLOG_DIR = os.path.join(ROOT, "blog")
SITE = "https://redteamleaders.com"
COURSES = "https://courses.redteamleaders.com"

E = html.escape


# ---------------------------------------------------------------- front matter

def unquote_scalar(value):
    """Drop the matching quote pair a YAML scalar needs when it contains a colon."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_front_matter(text):
    """Read the key: value block between the opening and closing --- lines."""
    if not text.startswith("---"):
        raise ValueError("post is missing its front matter block")
    end = text.index("\n---", 3)
    raw, body = text[3:end], text[end + 4:]
    meta, key = {}, None
    for line in raw.splitlines():
        if not line.strip():
            continue
        if line.startswith("  - ") and key:
            meta.setdefault(key, [])
            if isinstance(meta[key], list):
                meta[key].append(unquote_scalar(line[4:].strip()))
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip(), unquote_scalar(value.strip())
        meta[key] = value if value else []
    return meta, body.strip()


# ------------------------------------------------------------------- markdown

INLINE_CODE = re.compile(r"`([^`]+)`")
BOLD = re.compile(r"\*\*([^*]+)\*\*")
ITALIC = re.compile(r"(?<![*\w])\*([^*\n]+)\*(?!\*)")
LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")


def inline(text):
    """Escape a line, then apply the inline markdown we support."""
    out = E(text)
    placeholders = []

    def keep(match):
        placeholders.append("<code>" + match.group(1) + "</code>")
        return "\x00%d\x00" % (len(placeholders) - 1)

    out = INLINE_CODE.sub(keep, out)
    out = BOLD.sub(r"<strong>\1</strong>", out)
    out = ITALIC.sub(r"<em>\1</em>", out)

    def link(match):
        href = match.group(2)
        ext = ' target="_blank" rel="noopener"' if href.startswith("http") and SITE not in href else ""
        return '<a href="%s"%s>%s</a>' % (href, ext, match.group(1))

    out = LINK.sub(link, out)
    for i, value in enumerate(placeholders):
        out = out.replace("\x00%d\x00" % i, value)
    return out


def slugify(text):
    text = re.sub(r"<[^>]+>", "", text).lower()
    text = re.sub(r"[^a-z0-9\s-]", "", text)
    return re.sub(r"\s+", "-", text.strip())[:60]


def render(body):
    """Turn the supported markdown subset into HTML. Returns (html, headings)."""
    lines = body.split("\n")
    out, headings = [], []
    i, n = 0, len(lines)

    while i < n:
        line = lines[i]

        # fenced code block
        if line.startswith("```"):
            lang = line[3:].strip()
            i += 1
            block = []
            while i < n and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1
            if lang.lower() == "mermaid":
                out.append('<figure class="diagram"><div class="mermaid">%s</div></figure>'
                           % E("\n".join(block)))
                continue
            label = ('<span class="code-lang">%s</span>' % E(lang)) if lang else ""
            out.append('<figure class="code">%s<pre><code>%s</code></pre></figure>'
                       % (label, E("\n".join(block))))
            continue

        # table
        if line.startswith("|") and i + 1 < n and set(lines[i + 1].replace("|", "").strip()) <= set("-: "):
            header = [c.strip() for c in line.strip("|").split("|")]
            i += 2
            rows = []
            while i < n and lines[i].startswith("|"):
                rows.append([c.strip() for c in lines[i].strip("|").split("|")])
                i += 1
            thead = "".join("<th>%s</th>" % inline(c) for c in header)
            tbody = "".join(
                "<tr>%s</tr>" % "".join("<td>%s</td>" % inline(c) for c in row)
                for row in rows
            )
            out.append('<div class="table-wrap"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>'
                       % (thead, tbody))
            continue

        # headings
        match = re.match(r"^(#{2,3})\s+(.*)$", line)
        if match:
            level = len(match.group(1))
            text = inline(match.group(2))
            anchor = slugify(match.group(2))
            if level == 2:
                headings.append((anchor, re.sub(r"<[^>]+>", "", text)))
            out.append('<h%d id="%s">%s</h%d>' % (level, anchor, text, level))
            i += 1
            continue

        # callout
        if line.startswith("> "):
            block = []
            while i < n and lines[i].startswith("> "):
                block.append(lines[i][2:])
                i += 1
            out.append('<aside class="callout">%s</aside>' % inline(" ".join(block)))
            continue

        # unordered list
        if line.startswith("- "):
            items = []
            while i < n and lines[i].startswith("- "):
                items.append("<li>%s</li>" % inline(lines[i][2:]))
                i += 1
            out.append("<ul>%s</ul>" % "".join(items))
            continue

        # ordered list
        if re.match(r"^\d+\.\s", line):
            items = []
            while i < n and re.match(r"^\d+\.\s", lines[i]):
                items.append("<li>%s</li>" % inline(re.sub(r"^\d+\.\s", "", lines[i])))
                i += 1
            out.append("<ol>%s</ol>" % "".join(items))
            continue

        # rule
        if line.strip() == "---":
            out.append("<hr>")
            i += 1
            continue

        # paragraph
        if line.strip():
            para = [line]
            i += 1
            while i < n and lines[i].strip() and not re.match(r"^(#{2,3}\s|[-|>]|\d+\.\s|```)", lines[i]):
                para.append(lines[i])
                i += 1
            out.append("<p>%s</p>" % inline(" ".join(para)))
            continue

        i += 1

    return "\n".join(out), headings


# -------------------------------------------------------------------- catalog

def load_catalog():
    """Map course id to (kind, title, description) so posts can cite real courses."""
    path = os.path.join(ROOT, "_blog", "courses.txt")
    catalog = {}
    if not os.path.exists(path):
        return catalog
    for line in open(path, encoding="utf-8"):
        if line.strip():
            kind, cid, title, desc = line.rstrip("\n").split("|", 3)
            catalog[cid] = (kind, title, desc)
    return catalog


CATALOG = load_catalog()


def course_cards(ids):
    cards = []
    for cid in ids:
        if cid not in CATALOG:
            continue
        kind, title, desc = CATALOG[cid]
        cards.append(
            '<li><a href="%s/%s/%s">'
            '<span class="course-kind">%s</span>'
            '<h3>%s</h3><p>%s</p>'
            '<span class="card-cta">Open on the course platform</span>'
            "</a></li>" % (COURSES, kind, cid, "Certification" if kind == "exams" else "Course",
                           E(title), E(desc))
        )
    return "".join(cards)


# ------------------------------------------------------------------- template

def chrome():
    """Reuse the header and footer already published on the Academy page."""
    source = open(os.path.join(ROOT, "academy", "index.html"), encoding="utf-8").read()
    header = re.search(r"(  <a class=\"skip\".*?</header>)", source, re.S).group(1)
    header = header.replace(' aria-current="page"', "")
    footer = re.search(r"(  <footer.*?</footer>)", source, re.S).group(1)
    head = re.search(r"(  <link rel=\"icon\".*?<link rel=\"stylesheet\" href=\"[^\"]*\">)", source, re.S).group(1)
    return header, footer, head


HEADER, FOOTER, HEAD_COMMON = chrome()
STICKY = '  <a href="%s/" class="sticky-cta">Access courses</a>' % COURSES



MERMAID_HEAD = """  <script type="module">
    import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
    mermaid.initialize({
      startOnLoad: true,
      securityLevel: 'strict',
      theme: 'base',
      themeVariables: {
        darkMode: true,
        background: '#0a0a0a',
        primaryColor: '#141414',
        primaryBorderColor: '#c81e26',
        primaryTextColor: '#e4e4e4',
        lineColor: '#6b6b6b',
        secondaryColor: '#161616',
        tertiaryColor: '#0e0e0e',
        fontFamily: 'ui-sans-serif, system-ui, sans-serif',
        fontSize: '15px'
      }
    });
  </script>"""

def page(title, description, canonical, body, ld, extra_head=""):
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s</title>
  <meta name="description" content="%s">
  <meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1">
  <link rel="canonical" href="%s">
  <meta name="theme-color" content="#000000">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="Red Team Leaders">
  <meta property="og:title" content="%s">
  <meta property="og:description" content="%s">
  <meta property="og:url" content="%s">
  <meta property="og:image" content="%s/assets/og-image.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="%s">
  <meta name="twitter:description" content="%s">
  <meta name="twitter:image" content="%s/assets/og-image.png">
%s
%s
  <script type="application/ld+json">
%s
  </script>
</head>
<body>
%s

  <main id="main">
%s
  </main>

%s

%s

  <script src="/script.js?v=8" defer></script>
</body>
</html>
""" % (E(title), E(description), canonical, E(title), E(description), canonical, SITE,
       E(title), E(description), SITE, HEAD_COMMON, extra_head,
       json.dumps(ld, ensure_ascii=False, indent=1), HEADER, body, STICKY, FOOTER)


# ---------------------------------------------------------------------- build

def read_posts():
    posts = []
    for name in sorted(os.listdir(POSTS_DIR)):
        if not name.endswith(".md"):
            continue
        meta, body = parse_front_matter(open(os.path.join(POSTS_DIR, name), encoding="utf-8").read())
        meta["slug"] = meta.get("slug") or name[:-3]
        meta["body"] = body
        posts.append(meta)
    posts.sort(key=lambda p: p.get("date", ""), reverse=True)
    return posts


SUFFIX = " | Red Team Leaders"


def seo_title(post):
    """Keep the browser/SERP title under 60 characters so Google shows it whole."""
    explicit = post.get("seo_title")
    if explicit:
        return explicit + SUFFIX if len(explicit) + len(SUFFIX) <= 60 else explicit[:60]
    raw = post["title"]
    if len(raw) + len(SUFFIX) <= 60:
        return raw + SUFFIX
    if len(raw) <= 60:
        return raw
    for sep in (":", " - ", " \u2014 ", " \u2013 "):
        head = raw.split(sep)[0].strip()
        if 20 <= len(head) <= 60:
            return head + SUFFIX if len(head) + len(SUFFIX) <= 60 else head
    cut = raw[:60]
    return cut[:cut.rfind(" ")] if " " in cut else cut


def seo_description(post, fallback=""):
    """Keep the meta description under 155 characters, cut on a word boundary."""
    text = post.get("seo_description") or post.get("excerpt") or fallback
    text = " ".join(text.split())
    if len(text) <= 155:
        return text
    kept = ""
    for part in re.findall(r"[^.!?]+[.!?]+\s*", text):
        if len(kept) + len(part.rstrip()) > 155:
            break
        kept += part
    kept = kept.strip()
    if len(kept) >= 60:
        return kept
    cut = text[:154]
    if " " in cut:
        cut = cut[:cut.rfind(" ")]
    return cut.rstrip(" ,;:-") + "\u2026"


def read_time(body):
    words = len(re.sub(r"[^\w\s]", " ", body).split())
    return max(3, round(words / 220))


def build_post(post, others):
    body_html, headings = render(post["body"])
    url = "%s/blog/%s/" % (SITE, post["slug"])
    takeaways = post.get("takeaways") or []
    courses = post.get("courses") or []

    takeaway_html = ""
    if takeaways:
        takeaway_html = (
            '<aside class="takeaways" aria-labelledby="takeaways-title">'
            '<h2 id="takeaways-title">Key takeaways</h2><ul>%s</ul></aside>'
            % "".join("<li>%s</li>" % inline(t) for t in takeaways)
        )

    toc_html = ""
    if len(headings) > 2:
        toc_html = (
            '<nav class="toc" aria-label="On this page"><h2>On this page</h2><ol>%s</ol></nav>'
            % "".join('<li><a href="#%s">%s</a></li>' % (a, t) for a, t in headings)
        )

    cta_html = (
        '<section class="post-cta"><h2>Train on this</h2>'
        '<p>Red Team Leaders Academy turns the techniques in this analysis into hands-on labs. '
        'More than 120,000 students train with us.</p>'
        '<ul class="course-cards">%s</ul>'
        '<a href="%s/" class="btn btn-black btn-xl">Access all courses</a>'
        "</section>" % (course_cards(courses), COURSES)
    )

    sources = post.get("sources") or []
    sources_html = ""
    if sources:
        items = []
        for entry in sources:
            label, href = entry.rsplit(" | ", 1)
            items.append('<li><a href="%s" target="_blank" rel="noopener nofollow">%s</a></li>' % (href, E(label)))
        sources_html = '<section class="sources"><h2 id="sources">Sources</h2><ol>%s</ol></section>' % "".join(items)

    related = [p for p in others if p["slug"] != post["slug"]][:3]
    related_html = ""
    if related:
        related_html = (
            '<section class="related"><h2>More research</h2><ul class="cat-list">%s</ul></section>'
            % "".join('<li class="cat-item"><a href="/blog/%s/"><h3>%s</h3><p>%s</p></a></li>'
                      % (p["slug"], E(p["title"]), E(p["excerpt"])) for p in related)
        )

    body = """    <article class="post">
      <div class="wrap post-head">
        <nav class="crumbs" aria-label="Breadcrumb">
          <a href="/">Home</a> <span>/</span> <a href="/blog/">Blog</a> <span>/</span> <span>%s</span>
        </nav>
        <p class="post-meta"><span class="post-cat">%s</span><time datetime="%s">%s</time><span>%d min read</span></p>
        <h1 class="post-title">%s</h1>
        <p class="post-dek">%s</p>
      </div>

      <div class="wrap post-body">
%s
%s
%s
%s
%s
      </div>

      <div class="wrap">
%s
%s
      </div>
    </article>
""" % (E(post["category"]), E(post["category"]), post["date"], pretty_date(post["date"]),
       read_time(post["body"]), E(post["title"]), inline(post["dek"]),
       takeaway_html, toc_html, body_html, sources_html, byline(post),
       cta_html, related_html)

    ld = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "BlogPosting",
                "@id": url + "#article",
                "headline": post["title"],
                "description": post["excerpt"],
                "datePublished": post["date"],
                "dateModified": post.get("updated", post["date"]),
                "inLanguage": "en",
                "url": url,
                "image": SITE + "/assets/og-image.png",
                "articleSection": post["category"],
                "keywords": post.get("keywords", ""),
                "author": {"@type": "Organization", "name": "Red Team Leaders", "url": SITE + "/"},
                "publisher": {
                    "@type": "Organization",
                    "name": "Red Team Leaders",
                    "url": SITE + "/",
                    "logo": {"@type": "ImageObject", "url": SITE + "/assets/logo.png"},
                },
                "mainEntityOfPage": {"@type": "WebPage", "@id": url},
            },
            {
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "name": "Home", "item": SITE + "/"},
                    {"@type": "ListItem", "position": 2, "name": "Blog", "item": SITE + "/blog/"},
                    {"@type": "ListItem", "position": 3, "name": post["title"], "item": url},
                ],
            },
        ],
    }

    faqs = post.get("faq") or []
    if faqs:
        ld["@graph"].append({
            "@type": "FAQPage",
            "mainEntity": [
                {"@type": "Question", "name": q.split(" || ")[0],
                 "acceptedAnswer": {"@type": "Answer", "text": q.split(" || ")[1]}}
                for q in faqs
            ],
        })

    out_dir = os.path.join(BLOG_DIR, post["slug"])
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as handle:
        extra = MERMAID_HEAD if 'class="mermaid"' in body else ""
        handle.write(page(seo_title(post), seo_description(post), url, body, ld, extra))


def byline(post):
    return (
        '<aside class="byline">'
        '<p><strong>Red Team Leaders Research</strong></p>'
        '<p>We run AI-powered penetration tests and teach offensive security to more than 120,000 students. '
        'This analysis is built from the vendor advisories and primary research listed above. '
        'It is written for defenders and authorized testers.</p>'
        "</aside>"
    )


def pretty_date(value):
    y, m, d = (int(x) for x in value.split("-"))
    months = ["January", "February", "March", "April", "May", "June", "July",
              "August", "September", "October", "November", "December"]
    return "%s %d, %d" % (months[m - 1], d, y)


def build_index(posts):
    cards = "".join(
        '<li class="post-card"><a href="/blog/%s/">'
        '<p class="post-meta"><span class="post-cat">%s</span><time datetime="%s">%s</time></p>'
        '<h2>%s</h2><p class="post-card-dek">%s</p>'
        '<span class="card-cta">Read the analysis</span></a></li>'
        % (p["slug"], E(p["category"]), p["date"], pretty_date(p["date"]), E(p["title"]), E(p["excerpt"]))
        for p in posts
    )

    body = """    <section class="page-hero">
      <div class="wrap">
        <h1 class="page-title">Threat research and vulnerability analysis.</h1>
        <p class="page-lede">Technical breakdowns of the vulnerabilities being exploited right now: how they work, how to detect them, and how to fix them. Written by the team behind Red Team Leaders Academy.</p>
        <div class="hero-actions">
          <a href="%s/" class="btn btn-red">Access courses</a>
          <a href="/catalog/" class="btn btn-line">See the full catalog</a>
        </div>
      </div>
    </section>

    <div class="wrap">
      <ul class="post-list">
%s
      </ul>
    </div>

    <section class="cta-band">
      <div class="wrap">
        <h2>Reading about it is not the same as doing it.</h2>
        <a href="%s/" class="btn btn-black btn-xl">Go to courses.redteamleaders.com</a>
      </div>
    </section>
""" % (COURSES, cards, COURSES)

    ld = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "Blog",
                "@id": SITE + "/blog/#blog",
                "url": SITE + "/blog/",
                "name": "Red Team Leaders Research",
                "description": "Technical analysis of actively exploited vulnerabilities, with detection and mitigation guidance.",
                "inLanguage": "en",
                "publisher": {"@type": "Organization", "name": "Red Team Leaders", "url": SITE + "/"},
                "blogPost": [
                    {"@type": "BlogPosting", "headline": p["title"], "description": p["excerpt"],
                     "datePublished": p["date"], "url": "%s/blog/%s/" % (SITE, p["slug"])}
                    for p in posts
                ],
            },
            {
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "name": "Home", "item": SITE + "/"},
                    {"@type": "ListItem", "position": 2, "name": "Blog", "item": SITE + "/blog/"},
                ],
            },
        ],
    }

    os.makedirs(BLOG_DIR, exist_ok=True)
    with open(os.path.join(BLOG_DIR, "index.html"), "w", encoding="utf-8") as handle:
        handle.write(page(
            "Threat Research & Vulnerability Analysis | Red Team Leaders",
            "Technical analysis of actively exploited vulnerabilities: root cause, attack chain, detection content and mitigation, from the Red Team Leaders team.",
            SITE + "/blog/", body, ld))


def build_home_teaser(posts):
    """Refresh the six newest posts inside the markers on the home page."""
    path = os.path.join(ROOT, "index.html")
    source = open(path, encoding="utf-8").read()
    if "<!-- BLOG:START -->" not in source:
        return
    cards = "".join(
        '\n          <li class="post-card"><a href="/blog/%s/">'
        '<p class="post-meta"><span class="post-cat">%s</span><time datetime="%s">%s</time></p>'
        '<h2>%s</h2><p class="post-card-dek">%s</p>'
        '<span class="card-cta">Read the analysis</span></a></li>'
        % (p["slug"], E(p["category"]), p["date"], pretty_date(p["date"]), E(p["title"]), E(p["excerpt"]))
        for p in posts[:6]
    )
    block = '<!-- BLOG:START -->\n        <ul class="post-list">%s\n        </ul>\n        <!-- BLOG:END -->' % cards
    source = re.sub(r"<!-- BLOG:START -->.*?<!-- BLOG:END -->", lambda m: block, source, flags=re.S)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(source)


def build_page_teasers(posts):
    """Link the newest posts from the catalog and academy pages.

    A post that is only linked from /blog/ and the home page picks up very
    little internal link equity. These two pages are the strongest on the
    site after the home page, so every post gets a link from them.
    """
    items = "".join(
        '\n          <li><a href="/blog/%s/"><span class="rl-date">%s</span>'
        '<span class="rl-title">%s</span></a></li>'
        % (p["slug"], pretty_date(p["date"]), E(p["title"]))
        for p in posts[:8]
    )
    block = ('<!-- BLOG:START -->\n        <ul class="research-links">%s\n        </ul>\n'
             '        <!-- BLOG:END -->' % items)
    for name in ("catalog/index.html", "academy/index.html"):
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        if "<!-- BLOG:START -->" not in source:
            continue
        source = re.sub(r"<!-- BLOG:START -->.*?<!-- BLOG:END -->",
                        lambda m: block, source, flags=re.S)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source)


def build_sitemap(posts):
    urls = ['  <url>\n    <loc>%s/blog/</loc>\n    <lastmod>%s</lastmod>\n'
            '    <changefreq>weekly</changefreq>\n    <priority>0.9</priority>\n  </url>'
            % (SITE, posts[0]["date"] if posts else str(date.today()))]
    for p in posts:
        urls.append('  <url>\n    <loc>%s/blog/%s/</loc>\n    <lastmod>%s</lastmod>\n'
                    '    <changefreq>monthly</changefreq>\n    <priority>0.8</priority>\n  </url>'
                    % (SITE, p["slug"], p.get("updated", p["date"])))
    with open(os.path.join(ROOT, "sitemap-blog.xml"), "w", encoding="utf-8") as handle:
        handle.write('<?xml version="1.0" encoding="UTF-8"?>\n'
                     '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                     + "\n".join(urls) + "\n</urlset>\n")
    bump_sitemap_index(posts[0]["date"] if posts else str(date.today()))


def bump_sitemap_index(newest):
    """Google re-reads a child sitemap sooner when the index says it changed."""
    path = os.path.join(ROOT, "sitemap.xml")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    marker = "sitemap-blog.xml</loc>"
    at = text.find(marker)
    if at == -1:
        return
    start = text.find("<lastmod>", at)
    end = text.find("</lastmod>", start)
    if start == -1 or end == -1:
        return
    text = text[:start] + "<lastmod>" + newest + text[end:]
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def build_llms(posts):
    """Keep the blog list in llms.txt current so AI crawlers see every post."""
    path = os.path.join(ROOT, "llms.txt")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    start, end = "<!-- BLOG:START -->", "<!-- BLOG:END -->"
    a, b = text.find(start), text.find(end)
    if a == -1 or b == -1:
        return
    lines = "".join(
        "- [%s](%s/blog/%s/): %s\n" % (p["title"], SITE, p["slug"], p["excerpt"])
        for p in posts
    )
    text = text[:a + len(start)] + "\n" + lines + text[b:]
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def main():
    posts = read_posts()
    if not posts:
        print("no posts found in _blog/posts/")
        return 1
    for post in posts:
        build_post(post, posts)
    build_index(posts)
    build_home_teaser(posts)
    build_page_teasers(posts)
    build_sitemap(posts)
    build_llms(posts)
    print("built %d posts" % len(posts))
    for post in posts:
        print("  /blog/%s/" % post["slug"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
