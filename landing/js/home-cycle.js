// Work cycle: the six steps light up in turn and, with each, the modules and
// traffic-flow steps it uses. Pointing at or focusing any block pauses the
// cycle and lights the blocks related to it instead.
import { CYCLE_LINKS, relatedOf } from './home-data.js';
import { markLinked } from './home-info.js';

const STEP_MS = 2600;
let step = 1;
let timer = 0;
let held = null;
let running = false;

function showStep(n) {
  for (const button of document.querySelectorAll('.cyc')) {
    button.classList.toggle('is-active', Number(button.dataset.step) === n);
  }
  if (!held) markLinked(CYCLE_LINKS[n]);
}

function tick() {
  if (!held) {
    step = (step % 6) + 1;
    showStep(step);
  }
}

function hold(id) {
  held = id;
  if (id) {
    const cycleStep = /^cyc-(\d)$/.exec(id);
    if (cycleStep) showStep(Number(cycleStep[1]));
    markLinked(relatedOf(id));
  } else {
    showStep(step);
  }
}

export function setCycleRunning(on) {
  running = on;
  clearInterval(timer);
  if (on) {
    timer = setInterval(tick, STEP_MS);
    showStep(step);
  } else {
    for (const button of document.querySelectorAll('.cyc.is-active')) button.classList.remove('is-active');
    if (!held) markLinked([]);
  }
}

export function initCycle(stage) {
  const blockFrom = (event) => event.target.closest('.hit[data-info]');
  stage.addEventListener('pointerover', (event) => {
    const block = blockFrom(event);
    if (block && block.dataset.info !== held) hold(block.dataset.info);
  });
  stage.addEventListener('pointerleave', () => hold(null));
  stage.addEventListener('pointerout', (event) => {
    if (!event.relatedTarget || !stage.contains(event.relatedTarget)) hold(null);
  });
  stage.addEventListener('focusin', (event) => {
    const block = blockFrom(event);
    if (block) hold(block.dataset.info);
  });
  stage.addEventListener('focusout', (event) => {
    if (!stage.contains(event.relatedTarget)) hold(null);
  });
  return { running: () => running };
}
