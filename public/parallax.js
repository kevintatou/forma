(() => {
  const hero = document.querySelector('.hero');
  const artwork = document.querySelector('.hero-art img');
  if (!hero || !artwork) return;

  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const compactScreen = window.matchMedia('(max-width: 650px)');
  let frame = 0;

  function render() {
    frame = 0;
    if (reducedMotion.matches || compactScreen.matches) {
      artwork.style.translate = '';
      return;
    }
    const progress = Math.max(0, -hero.getBoundingClientRect().top);
    const offset = Math.min(24, progress * 0.06);
    artwork.style.translate = '0 ' + offset.toFixed(2) + 'px';
  }

  function schedule() {
    if (!frame) frame = requestAnimationFrame(render);
  }

  window.addEventListener('scroll', schedule, { passive: true });
  window.addEventListener('resize', schedule, { passive: true });
  window.addEventListener('pageshow', schedule);
  reducedMotion.addEventListener('change', schedule);
  compactScreen.addEventListener('change', schedule);
  schedule();
})();
