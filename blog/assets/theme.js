(() => {
  let preference;
  try { preference = localStorage.getItem('hydir-theme'); } catch {}
  const system = matchMedia('(prefers-color-scheme: dark)');
  const apply = dark => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    document.querySelectorAll('[data-theme-toggle]').forEach(button => {
      button.textContent = dark ? 'Light mode' : 'Dark mode';
      button.setAttribute('aria-pressed', String(dark));
    });
  };
  apply(preference ? preference === 'dark' : system.matches);
  document.addEventListener('DOMContentLoaded', () => {
    apply(document.documentElement.dataset.theme === 'dark');
    document.querySelectorAll('[data-theme-toggle]').forEach(button => button.addEventListener('click', () => {
      preference = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem('hydir-theme', preference); } catch {}
      apply(preference === 'dark');
    }));
    const search = document.querySelector('.site-search');
    if (search) {
      const input = search.querySelector('input');
      const results = search.querySelector('ul');
      let index;
      const close = () => { results.hidden = true; results.replaceChildren(); };
      // Titles first, then section headings, then page descriptions.
      const rank = (pages, query) => pages.flatMap(page => {
        const title = page.title.toLowerCase();
        const sections = page.sections.filter(([, heading]) => heading.toLowerCase().includes(query))
          .map(([id, heading]) => [2, id ? `${page.url}#${id}` : page.url, heading, page.title]);
        if (title.includes(query)) return [[title.startsWith(query) ? 0 : 1, page.url, page.title, page.text], ...sections.filter(hit => hit[2] !== page.title)];
        return sections.length ? sections : page.text.toLowerCase().includes(query) ? [[3, page.url, page.title, page.text]] : [];
      }).sort((a, b) => a[0] - b[0]).slice(0, 8);
      const show = async () => {
        index ??= fetch('/search.json').then(response => response.json());
        const pages = await index;
        const query = input.value.trim().toLowerCase();
        if (!query) return close();
        results.replaceChildren(...rank(pages, query).map(([, href, label, context]) => {
          const item = document.createElement('li');
          const link = item.appendChild(document.createElement('a'));
          link.href = href;
          link.textContent = label;
          link.appendChild(document.createElement('span')).textContent = context;
          return item;
        }));
        if (!results.children.length) {
          const empty = results.appendChild(document.createElement('li'));
          empty.className = 'search-empty';
          empty.textContent = 'No matching pages or sections.';
        }
        results.hidden = false;
      };
      search.hidden = false;
      input.addEventListener('input', show);
      search.addEventListener('submit', async event => {
        event.preventDefault();
        await show();
        results.querySelector('a')?.click();
      });
      search.addEventListener('keydown', event => {
        const links = [input, ...results.querySelectorAll('a')];
        const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
        if (event.key === 'Escape') { close(); input.focus(); }
        if (!step || results.hidden) return;
        event.preventDefault();
        links[(links.indexOf(document.activeElement) + step + links.length) % links.length].focus();
      });
      document.addEventListener('click', event => { if (!search.contains(event.target)) close(); });
    }
  });
  system.addEventListener('change', event => { if (!preference) apply(event.matches); });
})();
