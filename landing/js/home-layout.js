// Fits the 1672x941 stage to the window on wide screens. Below 1100px the
// blocks flow in a column (CSS only) and no scale is applied.
const STAGE_W = 1672;
const STAGE_H = 941;
const DESKTOP = window.matchMedia('(min-width: 1100px)');

function fit(frame) {
  if (!DESKTOP.matches) {
    frame.style.removeProperty('--s');
    return;
  }
  const width = document.documentElement.clientWidth;
  const height = window.innerHeight;
  const byWidth = width / STAGE_W;
  // Fit the whole stage when the window is landscape; on tall windows fill the width.
  const scale = width / height > 1.45 ? Math.min(byWidth, height / STAGE_H) : byWidth;
  frame.style.setProperty('--s', scale.toFixed(4));
}

export function initLayout(frame) {
  let pending = 0;
  const schedule = () => {
    cancelAnimationFrame(pending);
    pending = requestAnimationFrame(() => fit(frame));
  };
  fit(frame);
  window.addEventListener('resize', schedule);
  DESKTOP.addEventListener('change', schedule);
}

// Stage scale in effect (1 on narrow screens).
export function stageScale(frame) {
  return Number(frame.style.getPropertyValue('--s')) || 1;
}
