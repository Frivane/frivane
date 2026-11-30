// Home page entry point: the infographic. Without JavaScript the page shows
// English text and every block; with it, the page is translated, fitted to
// the window, animated and every block opens its description.
import { initI18n, t, onLanguageChange } from './i18n.js';
import { initLayout } from './home-layout.js';
import { initInfo } from './home-info.js';
import { initCycle, setCycleRunning } from './home-cycle.js';
import { initFlow, setFlowRunning } from './home-flow.js';
import { initSky, setSkyRunning } from './home-sky.js';
import { loadDownloads } from './home-downloads.js';

const root = document.documentElement;
root.classList.add('js');
const stage = document.getElementById('stage');
const toggle = document.getElementById('motion-toggle');
const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
let paused = false;
let visible = true;

function applyMotion() {
  const on = !reduced.matches && !paused && !document.hidden && visible;
  root.classList.toggle('motion-off', reduced.matches || paused);
  setCycleRunning(!reduced.matches && !paused);
  setFlowRunning(on);
  setSkyRunning(on);
  toggle.hidden = reduced.matches;
  toggle.setAttribute('aria-pressed', String(paused));
  toggle.textContent = t(paused ? 'ui.play' : 'ui.pause');
  toggle.setAttribute('data-i18n', paused ? 'ui.play' : 'ui.pause');
}

// Decoration must never stop the page from being translated and usable.
function safely(step) {
  try {
    step();
  } catch (error) {
    console.warn('home: decoration skipped', error);
  }
}

initLayout(document.getElementById('frame'));
safely(() => initSky(document.getElementById('sky')));
safely(() => initFlow(document.getElementById('flow-packets')));
initCycle(stage);
initInfo(stage);

toggle.addEventListener('click', () => {
  paused = !paused;
  applyMotion();
});
reduced.addEventListener('change', applyMotion);
document.addEventListener('visibilitychange', applyMotion);
new IntersectionObserver((records) => {
  visible = records.some((record) => record.isIntersecting);
  applyMotion();
}).observe(stage);
onLanguageChange(applyMotion);

await Promise.all([initI18n({ base: 'i18n/main/' }), loadDownloads()]);
applyMotion();
requestAnimationFrame(() => stage.classList.add('ready'));
