// Diagram controls and side panel. The 3D scene is loaded only when the
// diagram approaches the viewport and WebGL 2 is available; otherwise the 2D
// SVG in the markup stays and follows the same controls.
import { t, onLanguageChange } from './i18n.js';
import { STEPS, panelKeys, labelKeys, effectiveCarrier, inDevelopment, stepInfo } from './scheme-story.js';

const MOTION_QUERY = '(prefers-reduced-motion: reduce)';
const SVG_NOTES = ['device', 'client', 'dpi', 'server', 'internet'];

function collect(figure) {
  const $ = (selector) => figure.querySelector(selector);
  const svgNotes = {};
  for (const id of SVG_NOTES) {
    const element = figure.querySelector(`#svg-note-${id}`);
    element.removeAttribute('data-i18n'); // managed here, per step
    svgNotes[id] = element;
  }
  return {
    stage: $('#scheme-stage'),
    prev: $('[data-act="prev"]'),
    next: $('[data-act="next"]'),
    motion: $('[data-act="motion"]'),
    dots: [...figure.querySelectorAll('[data-goto]')],
    scenarios: [...figure.querySelectorAll('[data-scenario]')],
    carriers: [...figure.querySelectorAll('[data-carrier]')].filter((el) => el.tagName === 'BUTTON'),
    stepOf: $('#panel-stepof'),
    title: $('#panel-title'),
    sees: $('#panel-sees'),
    hiddenWrap: $('#panel-hidden-wrap'),
    hidden: $('#panel-hidden'),
    real: $('#panel-real'),
    why: $('#panel-why'),
    note: $('#panel-note'),
    svgNotes,
  };
}

function setKey(element, key, vars) {
  element.setAttribute('data-i18n', key);
  if (vars) element.setAttribute('data-i18n-vars', JSON.stringify(vars));
  element.textContent = t(key, vars);
}

function resolveLabels(step, carrier) {
  const resolved = {};
  for (const [id, label] of Object.entries(labelKeys(step, carrier))) {
    resolved[id] = { ...label, name: t(label.name), note: label.note.map((key) => t(key)).join('\n') };
  }
  return resolved;
}

function renderControls(ui, state) {
  const carrier = effectiveCarrier(state.step, state.carrier);
  for (const button of ui.dots) {
    const n = Number(button.dataset.goto);
    if (n === state.step) button.setAttribute('aria-current', 'step');
    else button.removeAttribute('aria-current');
    button.toggleAttribute('data-done', n < state.step); // the steps already passed (progress track)
    button.setAttribute('aria-label', t('scheme.ctl.goto', { n, title: t(`scheme.step${n}.title`) }));
  }
  ui.prev.disabled = state.step === 1;
  ui.next.disabled = state.step === STEPS.length;
  for (const button of ui.scenarios) {
    button.setAttribute('aria-pressed', String(Number(button.dataset.scenario) === state.step));
  }
  for (const button of ui.carriers) {
    button.setAttribute('aria-pressed', String(button.dataset.carrier === carrier));
  }
  const animated = Boolean(state.scene) && !state.reduced;
  ui.motion.hidden = !animated;
  ui.motion.setAttribute('aria-pressed', String(state.paused));
  setKey(ui.motion, state.paused ? 'scheme.ctl.play' : 'scheme.ctl.pause');
}

function renderPanel(ui, state) {
  const keys = panelKeys(state.step, state.carrier);
  setKey(ui.stepOf, 'scheme.ctl.stepOf', { n: state.step, total: STEPS.length });
  setKey(ui.title, keys.title);
  setKey(ui.sees, keys.sees);
  ui.hiddenWrap.hidden = !keys.hidden;
  if (keys.hidden) setKey(ui.hidden, keys.hidden);
  setKey(ui.real, keys.real);
  setKey(ui.why, keys.why);
  const noteKey = state.fallback ? 'scheme.note.fallback' : (state.scene && state.reduced ? 'scheme.note.reduced' : null);
  ui.note.hidden = !noteKey;
  if (noteKey) setKey(ui.note, noteKey);
}

function renderSvgNotes(ui, labels) {
  for (const id of SVG_NOTES) {
    const element = ui.svgNotes[id];
    const lines = labels[id].note.split('\n');
    element.textContent = '';
    lines.forEach((line, index) => {
      const span = document.createElementNS('http://www.w3.org/2000/svg', 'tspan');
      span.setAttribute('x', element.getAttribute('x'));
      span.setAttribute('dy', index === 0 ? '0' : '16');
      span.textContent = line;
      element.append(span);
    });
  }
}

function render(figure, ui, state) {
  const info = stepInfo(state.step);
  const carrier = effectiveCarrier(state.step, state.carrier);
  figure.dataset.step = String(state.step);
  figure.dataset.carrier = carrier;
  renderControls(ui, state);
  renderPanel(ui, state);
  const labels = resolveLabels(state.step, state.carrier);
  renderSvgNotes(ui, labels);
  if (state.scene) {
    state.scene.setView({
      step: state.step, mode: info.mode, focus: info.focus, carrier, labels, preview: inDevelopment(carrier),
    });
    state.scene.setMotion(!state.reduced && !state.paused, state.reduced);
  }
}

function bindControls(ui, state, update) {
  const go = (step) => {
    state.step = Math.min(Math.max(step, 1), STEPS.length);
    // A carrier still in development is previewed at step 1 only.
    if (state.step !== 1 && inDevelopment(state.carrier)) state.carrier = 'https';
    update();
  };
  ui.prev.addEventListener('click', () => go(state.step - 1));
  ui.next.addEventListener('click', () => go(state.step + 1));
  for (const button of ui.dots) button.addEventListener('click', () => go(Number(button.dataset.goto)));
  for (const button of ui.scenarios) button.addEventListener('click', () => go(Number(button.dataset.scenario)));
  for (const button of ui.carriers) {
    button.addEventListener('click', () => {
      state.carrier = button.dataset.carrier;
      // The switching demo is HTTPS-only; an in-development carrier is a step 1 preview.
      if (state.step === 4 || inDevelopment(state.carrier)) state.step = 1;
      update();
    });
  }
  ui.motion.addEventListener('click', () => {
    state.paused = !state.paused;
    update();
  });
}

function supportsWebGL2() {
  try {
    const gl = document.createElement('canvas').getContext('webgl2');
    if (!gl) return false;
    const lose = gl.getExtension('WEBGL_lose_context');
    if (lose) lose.loseContext();
    return true;
  } catch {
    return false;
  }
}

function useFallback(figure, state, update) {
  if (state.scene) state.scene.dispose();
  state.scene = null;
  state.fallback = true;
  figure.dataset.mode = 'svg';
  update();
}

async function start3d(figure, ui, state, update) {
  if (!supportsWebGL2()) {
    useFallback(figure, state, update);
    return;
  }
  try {
    const { createScene } = await import('./scene.js');
    state.scene = createScene(ui.stage, { onFail: () => useFallback(figure, state, update) });
    figure.dataset.mode = '3d';
    update();
  } catch {
    useFallback(figure, state, update);
  }
}

function whenNear(element, callback) {
  if (!('IntersectionObserver' in window)) {
    callback();
    return;
  }
  const observer = new IntersectionObserver((entries) => {
    if (entries.some((entry) => entry.isIntersecting)) {
      observer.disconnect();
      callback();
    }
  }, { rootMargin: '600px 0px' });
  observer.observe(element);
}

export function initScheme(figure) {
  if (!figure) return;
  const ui = collect(figure);
  const motionQuery = window.matchMedia(MOTION_QUERY);
  const state = { step: 1, carrier: 'https', paused: false, reduced: motionQuery.matches, scene: null, fallback: false };
  const update = () => render(figure, ui, state);
  bindControls(ui, state, update);
  motionQuery.addEventListener('change', (event) => {
    state.reduced = event.matches;
    update();
  });
  onLanguageChange(update);
  figure.classList.add('is-live');
  update();
  whenNear(figure, () => start3d(figure, ui, state, update));
}
