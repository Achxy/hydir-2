# HydIR wiki

The site is static and uses a Wikipedia-style layout: a header with the logo and a search box, a sidebar with Navigation, Learn, and Contribute links, a tab row under each page title, a numbered contents box, and a full-width reading column in light and dark themes. `/features` summarizes implemented workflows and limits; `/tools` indexes first-party repository documentation. `scripts/wiki-page-layout.mjs` generates the header, sidebar, title tabs, contents box, and footer for every page, authored or generated; do not edit those regions by hand. `npm run render:blog` also writes `search.json`, the page and section index that the search box reads. Link previews show `assets/hydir-social-preview.png` (1200×630): a white dragon on `#4285f4` blue. `npm run render:blog` writes each page's Open Graph and X card tags from its title, description, and canonical URL; do not edit those tags by hand.

The site is static. The article index is `/blogs` and all three posts live under `/articles/`. The P-code guide and the mathematics and compiler-theory articles use the same shared styles, navigation, footer, light/dark themes, and reading width.

The articles are authored in `content/` as Markdown. The two theory articles also use inline `$...$` and display `$$...$$` LaTeX; display blocks can have a stable anchor, for example `$$ {#signed-comparison}`. `posts.json` holds metadata. The renderer owns these article pages and their draft-URL redirects; it never replaces the shared blog index.

~~~sh
# From the repository root:
npm ci --ignore-scripts
npm run render:blog
npm run check:blog
python3 scripts/check-wiki-site.py
npm run build:blog
python3 scripts/serve-wiki-site.py --port 4173
~~~

The renderer uses the existing vendored KaTeX 0.16.25 to produce HTML and MathML with strict parsing and no trusted HTML commands. It reuses `vendor/katex/` and its fonts; no additional math runtime or font copy is needed. Article text and equations work without JavaScript or a CDN. `assets/theory.js` marks display equations that overflow their column so that a scroll hint appears. `assets/theory.css` styles only the equations, diagrams, and static figures; the shared stylesheets own page typography and layout.

Generated pages are checked in alongside their Markdown sources. `npm run check:blog` rejects stale generated output or malformed mathematics, validates HTML, and checks site links and fragment targets. The Python checker verifies canonical routes, the sitemap, and local assets. The existing Pages build packages the full site, including clean article routes.

The mathematics and compiler-theory articles checked implementation claims against revision `b00835d7568801738a2ee01e42f6bd11ae537e81`. The P-code guide checks its `TEST` example and brief HydIR section against revision `34dbb5b11d71e43feb10e8e83e87f307b92012eb`. Its other listings are verbatim Ghidra 12.2 output for `examples/pcode-tour.elf`, which is built from `examples/pcode-tour.s` and `examples/pcode-tour.c`; the headless script `examples/DumpPcodeTour.java` regenerates `examples/pcode-tour.txt`. Source citations are pinned to those revisions. The articles distinguish implementation evidence from proof obligations.

`examples/signed-branch.smt2` is a standalone bitvector identity check. `examples/arithmetic-identities.smt2` contains six additional checks of carry, overflow, borrow, signed comparison, and sign-bit biasing. Z3 4.16.0 returned `unsat` for all seven queries. These queries do not execute or certify HydIR.

Building the site does not push, deploy, or change DNS.

Content reviewed on 1 October 2026 against the current checkout, including ongoing Windows Frida changes. Older capability, bridge, remote, and patch documents are dated contracts; current README and integration references take precedence for current behavior. Adding a public route requires updating the sitemap, Python route checker, and local preview server.

## Repository-backed technical documentation

`docs.json` selects the references published under `/docs/`. `scripts/render-wiki-docs.mjs` renders repository Markdown and site-authored workflow guides, with section navigation and source digests. Edit the repository source rather than generated HTML. Both normal rendering and stale-output checks include these references. Relative source links retain their repository context; matching whole-document links resolve to wiki pages. Source images link to the repository. The preview server and route checker load routes from the manifest. Add corresponding sitemap entries when adding a document.

The repository docs/ folder has been removed. The on-site references now use only integration, SDK, and README sources; the native, typed-model, and replay manuals formerly generated from that folder are removed.

The current on-site manual set includes 13 workflows. Site-authored guides live in `content/guides/`, including the first-run, desktop, native, scalar, transformation, service, and Triton manuals moved out of the root README. Source citations remain optional, and user-facing guide links stay on the site. `wiki-explainers.mjs` supplies theme-aware diagrams and worked examples. The theme toggle persists light/dark preference; the system preference supplies the initial default.
