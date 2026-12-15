(() => {
  document.querySelectorAll('[data-cmdk-trigger]').forEach((el) => {
    el.addEventListener('click', () => window.dispatchEvent(new CustomEvent('binray:open-cmdk')));
  });

  const themeBtns = document.querySelectorAll('[data-theme-toggle]');
  const syncLabels = () => {
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    themeBtns.forEach((btn) => {
      btn.textContent = isLight ? btn.dataset.dark : btn.dataset.light;
    });
  };
  syncLabels();
  themeBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      if (next === 'light') document.documentElement.setAttribute('data-theme', 'light');
      else document.documentElement.removeAttribute('data-theme');
      localStorage.setItem('binray-theme', next);
      syncLabels();
    });
  });

  const menuBtn = document.querySelector('[data-mobile-menu-toggle]');
  const menuPanel = document.getElementById('mobile-nav-panel');
  if (menuBtn && menuPanel) {
    const close = () => {
      menuPanel.classList.add('hidden');
      menuBtn.setAttribute('aria-expanded', 'false');
    };
    menuBtn.addEventListener('click', () => {
      const open = menuPanel.classList.toggle('hidden');
      menuBtn.setAttribute('aria-expanded', String(!open));
    });
    menuPanel.querySelectorAll('a, button').forEach((el) => el.addEventListener('click', close));
    window.addEventListener('keydown', (e) => e.key === 'Escape' && close());
  }
})();
