(() => {
  const hero = document.querySelector('.hero');
  const artwork = document.querySelector('.hero-art img');
  if (!hero || !artwork) return;

  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const pointer = window.matchMedia('(hover: hover) and (pointer: fine)');
  const compact = window.matchMedia('(max-width: 650px)');
  let frame = 0;
  let x = 0, y = 0, targetX = 0, targetY = 0;
  const enabled = () => !reducedMotion.matches && pointer.matches && !compact.matches;
  const clamp = value => Math.max(-1, Math.min(1, value));

  function render() {
    frame = 0;
    x += (targetX - x) * 0.12;
    y += (targetY - y) * 0.12;
    if (Math.abs(targetX - x) < 0.02 && Math.abs(targetY - y) < 0.02) {
      x = targetX;
      y = targetY;
    }
    artwork.style.translate = x.toFixed(2) + 'px ' + y.toFixed(2) + 'px';
    if (x !== targetX || y !== targetY) schedule();
  }

  function schedule() {
    if (!frame) frame = requestAnimationFrame(render);
  }

  function reset() {
    targetX = 0;
    targetY = 0;
    if (!enabled()) {
      if (frame) cancelAnimationFrame(frame);
      frame = 0;
      x = y = 0;
      artwork.style.translate = '';
    } else {
      schedule();
    }
  }

  hero.addEventListener('pointermove', event => {
    if (!enabled() || event.pointerType !== 'mouse') return;
    const rect = hero.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    targetX = clamp((event.clientX - rect.left) / rect.width * 2 - 1) * 12;
    targetY = clamp((event.clientY - rect.top) / rect.height * 2 - 1) * 8;
    schedule();
  }, { passive: true });
  hero.addEventListener('pointerleave', reset);
  hero.addEventListener('pointercancel', reset);
  window.addEventListener('blur', reset);
  window.addEventListener('resize', reset, { passive: true });
  window.addEventListener('pageshow', reset);
  reducedMotion.addEventListener('change', reset);
  pointer.addEventListener('change', reset);
  compact.addEventListener('change', reset);
})();
