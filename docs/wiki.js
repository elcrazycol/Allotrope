// Copy buttons, active nav highlight and latest-release version badges.
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.code-wrap').forEach((wrap) => {
    const pre = wrap.querySelector('pre');
    if (!pre || pre.classList.contains('no-copy')) return;
    const btn = document.createElement('button');
    btn.className = 'copy-btn';
    btn.type = 'button';
    btn.textContent = 'Копировать';
    btn.addEventListener('click', async () => {
      const text = pre.innerText;
      try {
        await navigator.clipboard.writeText(text);
      } catch (e) {
        const ta = document.createElement('textarea');
        ta.value = text; document.body.appendChild(ta); ta.select();
        document.execCommand('copy'); ta.remove();
      }
      btn.textContent = 'Скопировано';
      setTimeout(() => { btn.textContent = 'Копировать'; }, 1400);
    });
    wrap.appendChild(btn);
  });

  const path = location.pathname.split('/').pop() || 'index.html';
  const clientPages = ['clients.html', 'android.html', 'macos.html', 'windows.html'];
  const serverPages = ['server.html', 'server-plan.html', 'server-install.html', 'server-panel.html', 'server-extras.html'];
  document.querySelectorAll('.nav a').forEach((a) => {
    const href = a.getAttribute('href') || '';
    const active = href === path
      || (path === '' && href === 'index.html')
      || (href === 'clients.html' && clientPages.includes(path))
      || (href === 'server.html' && serverPages.includes(path));
    if (active) a.classList.add('active');
  });


  // Mobile navigation: inject a compact menu toggle and dropdown.
  const headerInner = document.querySelector('.site-header .inner');
  const nav = headerInner ? headerInner.querySelector('.nav') : null;
  if (headerInner && nav) {
    const toggle = document.createElement('button');
    toggle.className = 'nav-toggle';
    toggle.type = 'button';
    toggle.setAttribute('aria-label', 'Меню');
    toggle.setAttribute('aria-expanded', 'false');
    toggle.innerHTML = '<span></span><span></span><span></span>';
    headerInner.appendChild(toggle);
    const setOpen = (open) => {
      headerInner.classList.toggle('nav-open', open);
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    };
    toggle.addEventListener('click', (e) => {
      e.stopPropagation();
      setOpen(!headerInner.classList.contains('nav-open'));
    });
    nav.querySelectorAll('a').forEach((a) => a.addEventListener('click', () => setOpen(false)));
    document.addEventListener('click', (e) => {
      if (!headerInner.contains(e.target)) setOpen(false);
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') setOpen(false);
    });
  }

  const badges = document.querySelectorAll('[data-release-version]');
  if (badges.length) {
    fetch('https://api.github.com/repos/elcrazycol/Allotrope/releases/latest', {
      headers: { 'Accept': 'application/vnd.github+json' }
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((release) => {
        if (!release || !release.tag_name) return;
        badges.forEach((el) => { el.textContent = release.tag_name; });
      })
      .catch(() => {});
  }
});
