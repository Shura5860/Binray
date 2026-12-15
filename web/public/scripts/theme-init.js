(() => {
  if (localStorage.getItem('binray-theme') === 'light') {
    document.documentElement.setAttribute('data-theme', 'light');
  }
})();
