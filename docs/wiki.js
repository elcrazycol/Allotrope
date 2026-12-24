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
  document.querySelectorAll('.nav a').forEach((a) => {
    const href = a.getAttribute('href') || '';
    const active = href === path
      || (path === '' && href === 'index.html')
      || (href === 'clients.html' && clientPages.includes(path));
    if (active) a.classList.add('active');
  });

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
