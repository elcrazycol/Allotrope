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

// Cursor-follow background aura + live card parallax on client pages.
document.addEventListener('DOMContentLoaded', () => {
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduce) return;

  const page = location.pathname.split('/').pop() || 'index.html';
  const accents = {
    'clients.html': '79, 140, 255',
    'android.html': '79, 140, 255',
    'macos.html': '34, 197, 139',
    'windows.html': '164, 139, 255',
  };
  if (accents[page]) document.documentElement.style.setProperty('--aura-rgb', accents[page]);

  const aura = document.createElement('div');
  aura.className = 'cursor-aura';
  aura.setAttribute('aria-hidden', 'true');
  document.body.appendChild(aura);

  const auraTarget = { x: window.innerWidth * 0.5, y: window.innerHeight * 0.3 };
  const auraCur = { x: auraTarget.x, y: auraTarget.y };
  let auraRaf = 0;
  const auraTick = () => {
    auraCur.x += (auraTarget.x - auraCur.x) * 0.12;
    auraCur.y += (auraTarget.y - auraCur.y) * 0.12;
    document.documentElement.style.setProperty('--cx', auraCur.x.toFixed(1) + 'px');
    document.documentElement.style.setProperty('--cy', auraCur.y.toFixed(1) + 'px');
    const dx = auraTarget.x - auraCur.x;
    const dy = auraTarget.y - auraCur.y;
    if (Math.abs(dx) > 0.4 || Math.abs(dy) > 0.4) {
      auraRaf = requestAnimationFrame(auraTick);
    } else {
      auraRaf = 0;
    }
  };
  const kickAura = () => { if (!auraRaf) auraRaf = requestAnimationFrame(auraTick); };
  window.addEventListener('pointermove', (e) => {
    if (e.pointerType === 'touch') return;
    document.body.classList.add('cursor-active');
    auraTarget.x = e.clientX;
    auraTarget.y = e.clientY;
    kickAura();
  }, { passive: true });
  window.addEventListener('pointerleave', () => document.body.classList.remove('cursor-active'));
  window.addEventListener('blur', () => document.body.classList.remove('cursor-active'));

  const clamp = (v, min, max) => Math.min(max, Math.max(min, v));
  document.querySelectorAll('.platform-hero, .hero, .client-picker').forEach((hero) => {
    const visual = hero.querySelector('.platform-visual, .hero-art');
    const target = { mx: 0, my: 0, vx: 0, vy: 0 };
    const cur = { mx: 0, my: 0, vx: 0, vy: 0 };
    let raf = 0;
    const tick = () => {
      let moving = false;
      for (const key of ['mx', 'my', 'vx', 'vy']) {
        cur[key] += (target[key] - cur[key]) * 0.16;
        if (Math.abs(target[key] - cur[key]) > 0.002) moving = true;
        hero.style.setProperty('--' + key, cur[key].toFixed(4));
      }
      raf = moving ? requestAnimationFrame(tick) : 0;
    };
    const kick = () => { if (!raf) raf = requestAnimationFrame(tick); };
    hero.addEventListener('pointermove', (e) => {
      if (e.pointerType === 'touch') return;
      const r = hero.getBoundingClientRect();
      if (!r.width || !r.height) return;
      target.mx = clamp((((e.clientX - r.left) / r.width) - 0.5) * 2, -1, 1);
      target.my = clamp((((e.clientY - r.top) / r.height) - 0.5) * 2, -1, 1);
      if (visual) {
        const vr = visual.getBoundingClientRect();
        const pad = 24;
        const inside = e.clientX >= vr.left - pad && e.clientX <= vr.right + pad
          && e.clientY >= vr.top - pad && e.clientY <= vr.bottom + pad;
        if (inside) {
          target.vx = clamp((e.clientX - (vr.left + vr.width / 2)) / (vr.width / 2), -1, 1);
          target.vy = clamp((e.clientY - (vr.top + vr.height / 2)) / (vr.height / 2), -1, 1);
        } else {
          target.vx = 0;
          target.vy = 0;
        }
      }
      kick();
    }, { passive: true });
    hero.addEventListener('pointerleave', () => {
      target.mx = 0; target.my = 0; target.vx = 0; target.vy = 0;
      kick();
    });
    if (visual) {
      visual.addEventListener('pointerleave', () => {
        target.vx = 0; target.vy = 0;
        kick();
      });
    }
  });


  // Clients picker: per-row cursor parallax + accent aura swap.
  const pickRows = document.querySelectorAll('.pick-row');
  if (pickRows.length) {
    const rootEl = document.documentElement;
    pickRows.forEach((row) => {
      const rgb = getComputedStyle(row).getPropertyValue('--pick-rgb').trim() || '79, 140, 255';
      const target = { px: 0, py: 0 };
      const cur = { px: 0, py: 0 };
      let raf = 0;
      const tick = () => {
        let moving = false;
        for (const key of ['px', 'py']) {
          cur[key] += (target[key] - cur[key]) * 0.09;
          if (Math.abs(target[key] - cur[key]) > 0.002) moving = true;
          row.style.setProperty('--' + key, cur[key].toFixed(4));
        }
        raf = moving ? requestAnimationFrame(tick) : 0;
      };
      const kick = () => { if (!raf) raf = requestAnimationFrame(tick); };
      row.addEventListener('pointerenter', () => rootEl.style.setProperty('--aura-rgb', rgb));
      row.addEventListener('pointerleave', () => {
        rootEl.style.setProperty('--aura-rgb', '79, 140, 255');
        target.px = 0; target.py = 0;
        kick();
      });
      row.addEventListener('pointermove', (e) => {
        if (e.pointerType === 'touch') return;
        const r = row.getBoundingClientRect();
        if (!r.width || !r.height) return;
        target.px = clamp(((e.clientX - r.left) / r.width - 0.5) * 2, -1, 1);
        target.py = clamp(((e.clientY - r.top) / r.height - 0.5) * 2, -1, 1);
        kick();
      }, { passive: true });
    });
  }

  // Floating device showcase on the home page: smooth cursor tilt on each pick.
  document.querySelectorAll('.home-pick').forEach((pick) => {
    const target = { px: 0, py: 0 };
    const cur = { px: 0, py: 0 };
    let raf = 0;
    const tick = () => {
      let moving = false;
      for (const key of ['px', 'py']) {
        cur[key] += (target[key] - cur[key]) * 0.09;
        if (Math.abs(target[key] - cur[key]) > 0.002) moving = true;
        pick.style.setProperty('--' + key, cur[key].toFixed(4));
      }
      raf = moving ? requestAnimationFrame(tick) : 0;
    };
    const kick = () => { if (!raf) raf = requestAnimationFrame(tick); };
    pick.addEventListener('pointermove', (e) => {
      if (e.pointerType === 'touch') return;
      const r = pick.getBoundingClientRect();
      if (!r.width || !r.height) return;
      target.px = clamp(((e.clientX - r.left) / r.width - 0.5) * 2, -1, 1);
      target.py = clamp(((e.clientY - r.top) / r.height - 0.5) * 2, -1, 1);
      kick();
    }, { passive: true });
    pick.addEventListener('pointerleave', () => {
      target.px = 0; target.py = 0;
      kick();
    });
  });

  // Mobile clients showcase: swipeable single-device slides synced with tabs.
  document.querySelectorAll('.home-picks-mobile').forEach((root) => {
    const stage = root.querySelector('.hm-stage');
    const slides = [...root.querySelectorAll('.hm-slide')];
    const tabs = [...root.querySelectorAll('.hm-tab')];
    if (!stage || slides.length < 2 || tabs.length !== slides.length) return;
    const setActive = (index) => {
      tabs.forEach((t, i) => {
        t.classList.toggle('active', i === index);
        t.setAttribute('aria-selected', i === index ? 'true' : 'false');
      });
      slides.forEach((sl, i) => sl.classList.toggle('active', i === index));
    };
    tabs.forEach((tab, i) => tab.addEventListener('click', () => {
      setActive(i);
      stage.scrollTo({ left: i * stage.clientWidth, behavior: 'smooth' });
    }));
    let raf = 0;
    stage.addEventListener('scroll', () => {
      if (raf) return;
      raf = requestAnimationFrame(() => {
        raf = 0;
        const w = stage.clientWidth || 1;
        const i = Math.max(0, Math.min(slides.length - 1, Math.round(stage.scrollLeft / w)));
        setActive(i);
      });
    }, { passive: true });
  });
});


// Gentle scroll reveal for cards and sections (keeps hover transforms intact).
document.addEventListener('DOMContentLoaded', () => {
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const els = document.querySelectorAll('.section-head, .minimal-item, .arch, .teaser-card, .step, .doc-card');
  if (!els.length) return;
  if (reduce || !('IntersectionObserver' in window)) {
    els.forEach((el) => el.classList.add('in'));
    return;
  }
  document.documentElement.classList.add('js-reveal');
  els.forEach((el, idx) => {
    el.classList.add('reveal');
    const siblings = el.parentElement ? [...el.parentElement.children].filter((c) => c.classList.contains('reveal')) : [el];
    const order = Math.max(0, siblings.indexOf(el));
    el.style.setProperty('--reveal-delay', Math.min(order, 4) * 55 + 'ms');
  });
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) {
        entry.target.classList.add('in');
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.12, rootMargin: '0px 0px -6% 0px' });
  els.forEach((el) => observer.observe(el));
});
