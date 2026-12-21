const escape = text => text.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const repository = 'https://github.com/Achxy/hydir-2';
const logo = '<img src="/assets/hydir-logo.jpg" width="722" height="831" alt="HydIR dragon logo">';
const list = links => `<ul>${links.map(([href, label, mark = '']) => `<li${mark}><a href="${href}">${label}</a></li>`).join('')}</ul>`;

// Link-preview tags (Open Graph, X card) derived from the page's own head; the image size must match the PNG.
function linkPreview(html, source) {
  html = html.replace(/^[ \t]*<meta (?:property="og:|name="twitter:)[^>]*>\n/gm, '');
  const canonical = /^([ \t]*)<link rel="canonical" href="([^"]+)">$/m.exec(html);
  const title = /<title>([^<]+)<\/title>/.exec(html)?.[1];
  const description = /<meta name="description" content="([^"]+)">/.exec(html)?.[1];
  if (!canonical || !title || !description) throw new Error('Page needs a canonical URL, title, and description: ' + source);
  const og = {
    type: 'website', site_name: 'HydIR', title: title.replaceAll('"', '&quot;'), description, url: canonical[2],
    image: 'https://hydir.wiki/assets/hydir-social-preview.png', 'image:width': 1200, 'image:height': 630,
    'image:alt': 'White HydIR dragon logo on a blue background'
  };
  const tags = Object.entries(og).map(([key, value]) => `<meta property="og:${key}" content="${value}">`)
    .concat('<meta name="twitter:card" content="summary_large_image">');
  const end = canonical.index + canonical[0].length;
  return html.slice(0, end) + tags.map(tag => '\n' + canonical[1] + tag).join('') + html.slice(end);
}

// Every h2 gets a stable id and a permalink; the id and title pairs feed the table of contents.
function linkHeadings(html) {
  const used = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
  const headings = [];
  html = html.replace(/<h2([^>]*)>([\s\S]*?)<\/h2>/g, (_, attrs, inner) => {
    inner = inner.replace(/<a class="heading-anchor"[\s\S]*?<\/a>/g, '');
    const title = inner.replace(/<[^>]+>/g, '').trim();
    let id = /\bid="([^"]+)"/.exec(attrs)?.[1];
    if (!id) {
      const base = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'section';
      id = base;
      for (let n=2; used.has(id); n++) id = base + '-' + n;
      used.add(id);
      attrs += ` id="${id}"`;
    }
    headings.push([id,title]);
    return `<h2${attrs}>${inner}<a class="heading-anchor" href="#${id}" aria-label="Link to ${escape(title)}">#</a></h2>`;
  });
  return { html, headings };
}

// Sidebar portals. Article and documentation pages mark the index they belong to.
const portals = [
  ['Navigation', [['/', 'Main page'], ['/blogs', 'Articles'], ['/guides', 'Documentation'], ['/tools', 'Tools'], ['/features', 'Features']]],
  ['Learn', [['/start', 'Getting started'], ['/architecture', 'Architecture']]],
  ['Contribute', [[repository, 'Source code'], [repository + '/issues', 'Report an issue'], [repository + '/blob/main/CONTRIBUTING.md', 'Contributing'], ['/#maintainers', 'Maintainers']]]
];
const header = `<header class="site-header"><a class="brand" href="/" aria-label="HydIR home">${logo}<span class="brand-name">HydIR</span><span class="brand-tagline">Binary analysis framework</span></a><form class="site-search" role="search" hidden><label for="site-search-input">Search HydIR</label><input id="site-search-input" type="search" autocomplete="off" spellcheck="false" placeholder="Search HydIR"><button type="submit">Search</button><ul id="site-search-results" hidden></ul></form><div class="site-tools"><a href="${repository}">GitHub</a><button class="theme-toggle" type="button" data-theme-toggle aria-pressed="false">Dark mode</button></div></header>`;
const footer = `<footer class="site-footer"><div class="footer-copy"><p>HydIR is open-source software licensed under the <a href="${repository}/blob/main/LICENSE">GNU Affero General Public License v3.0</a>. See the repository for license notices and contribution guidelines.</p>${list(portals[2][1])}</div><a class="footer-brand" href="/" aria-label="HydIR home">${logo}</a></footer>`;

function sidebar(route) {
  const current = route.startsWith('/articles/') ? '/blogs' : route.startsWith('/docs/') ? '/guides' : route;
  return '<nav class="site-sidebar" aria-label="Site">' + portals.map(([title, links]) =>
    `<div class="portal"><p class="portal-title">${title}</p><ul>${links.map(([href, label]) => `<li><a href="${href}"${href === current ? ' aria-current="page"' : ''}>${label}</a></li>`).join('')}</ul></div>`).join('') + '</nav>';
}

// The tab row under the title: what the page is and where to discuss it.
function pageTabs(route) {
  const kind = route === '/' ? 'Main page' : route.startsWith('/articles/') ? 'Article' : 'Page';
  return '<nav class="page-tabs" aria-label="Page">' +
    list([[route, kind, ' class="is-selected" aria-current="page"'], [repository + '/issues', 'Discussion']]) +
    '</nav><p class="site-sub">HydIR project documentation</p>';
}

// Owns everything around a page's content: link previews, site chrome, title tabs, and the contents box.
export function polishWikiPage(html, { toc = true, source = 'blog/index.html' } = {}) {
  html = linkPreview(html.replace(/\r\n/g, '\n'), source);
  const route = new URL(/<link rel="canonical" href="([^"]+)">/.exec(html)[1]).pathname;
  const mainId = /<main\b[^>]*\bid="([^"]+)"/.exec(html)?.[1];
  if (!mainId || !html.includes('</h1>')) throw new Error('Page needs a main element with an id and an h1: ' + source);
  // Recompute generated navigation; preserve authored section IDs and links.
  html = html.replace(/<!-- page-toc -->[\s\S]*?<!-- \/page-toc -->\s*/g, '');
  const linked = linkHeadings(html);
  html = linked.html;
  const navigation = `<nav class="doc-toc" aria-label="Contents"><p><strong>Contents</strong></p><ol>${linked.headings.map(([id,title])=>`<li><a href="#${id}">${title}</a></li>`).join('')}</ol></nav>`;
  if (toc && linked.headings.length > 2) {
    if (/<nav class="doc-toc"/.test(html)) html = html.replace(/<nav class="doc-toc"[\s\S]*?<\/nav>/, navigation);
    else html = html.replace(/(<p class="lead">[\s\S]*?<\/p>)/, '$1\n<!-- page-toc -->'+navigation+'<!-- /page-toc -->');
  }
  const scripts = [.../<\/main>[\s\S]*<\/body>/.exec(html)[0].matchAll(/<script\b[^>]*><\/script>/g)].map(match => match[0] + '\n').join('');
  return html
    .replace(/\n<nav class="page-tabs"[\s\S]*?<p class="site-sub">[^<]*<\/p>/, '')
    .replace('</h1>', () => '</h1>\n' + pageTabs(route))
    .replace(/<body>[\s\S]*?(?=<main\b)/, () => `<body>\n<a class="skip" href="#${mainId}">Skip to content</a>\n${header}\n<div class="site-body">\n${sidebar(route)}\n`)
    .replace(/<\/main>[\s\S]*<\/body>/, () => `</main>\n</div>\n${footer}\n${scripts}</body>`)
    .replace(/[ \t]+$/gm, '');
}
