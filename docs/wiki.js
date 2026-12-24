// Copy buttons + active nav highlight.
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
  document.querySelectorAll('.nav a').forEach((a) => {
    const href = a.getAttribute('href') || '';
    if (href === path || (path === '' && href === 'index.html')) a.classList.add('active');
  });
});
