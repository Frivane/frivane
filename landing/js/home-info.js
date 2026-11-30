// Information panel. Every element with data-info opens it; the address keeps
// #info=<id> so a block can be linked to directly. Esc closes the panel and
// focus returns to the block that opened it.
import { t, onLanguageChange } from './i18n.js';
import { groupOf, moreLink, moreLabelKey, relatedOf } from './home-data.js';
import { renderDownload } from './home-downloads.js';

const HASH = /^#info=([a-z0-9-]+)$/;
let panel;
let opener = null;
let currentId = null;

function blockOf(id) {
  return document.querySelector(`.hit[data-info="${id}"]`);
}

// Title of a block: its visible label, or its accessible name for icon-only blocks.
function titleOf(id) {
  const block = blockOf(id);
  if (!block) return id;
  const label = block.getAttribute('aria-label');
  if (label) return label;
  const named = block.querySelector('.mod-name, .fl-name, .pipe-name, .brain-name, .hdr-title, .cyc-t');
  return (named || block).textContent.trim();
}

function renderRelated(id) {
  const wrap = panel.querySelector('#info-related');
  const list = panel.querySelector('#info-related-list');
  list.replaceChildren();
  const related = relatedOf(id).filter((other) => blockOf(other));
  for (const other of related) {
    const item = document.createElement('li');
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = titleOf(other).replace(/\s+/g, ' ');
    button.addEventListener('click', () => openInfo(other));
    button.addEventListener('mouseenter', () => markLinked([other]));
    button.addEventListener('mouseleave', () => markLinked([]));
    item.append(button);
    list.append(item);
  }
  wrap.hidden = related.length === 0;
}

export function markLinked(ids) {
  for (const element of document.querySelectorAll('.is-linked')) element.classList.remove('is-linked');
  for (const id of ids) blockOf(id)?.classList.add('is-linked');
}

function fill(id) {
  panel.querySelector('#info-group').textContent = t(`group.${groupOf(id)}`);
  panel.querySelector('#info-title').textContent = titleOf(id).replace(/\s+/g, ' ');
  panel.querySelector('#info-body').textContent = t(`info.${id}`);
  const more = panel.querySelector('#info-more');
  more.href = moreLink(id);
  more.textContent = t(moreLabelKey(id));
  renderRelated(id);
  renderDownload(panel.querySelector('#info-dl'), blockOf(id)?.dataset.os);
}

// The panel opens on the side away from the block, so the block stays visible.
function placeBeside(block) {
  const box = block.getBoundingClientRect();
  panel.classList.toggle('info-left', box.left + box.width / 2 > window.innerWidth * 0.55);
}

export function openInfo(id, { focusTitle = true, fromHash = false } = {}) {
  if (!blockOf(id)) return;
  document.querySelector('.hit.is-open')?.classList.remove('is-open');
  currentId = id;
  fill(id);
  blockOf(id).classList.add('is-open');
  placeBeside(blockOf(id));
  panel.hidden = false;
  if (!fromHash) history.replaceState(history.state, '', `#info=${id}`);
  // Focus goes to the close button, which shows a focus ring; the dialog is named by its title.
  if (focusTitle) panel.querySelector('#info-close').focus({ preventScroll: true });
}

export function closeInfo() {
  if (panel.hidden) return;
  panel.hidden = true;
  document.querySelector('.hit.is-open')?.classList.remove('is-open');
  currentId = null;
  markLinked([]);
  history.replaceState(history.state, '', window.location.pathname + window.location.search);
  if (opener && document.contains(opener)) opener.focus({ preventScroll: true });
  opener = null;
}

function onStageClick(event) {
  const hit = event.target.closest('[data-info]');
  if (!hit) return;
  event.preventDefault();
  if (hit.classList.contains('hit')) {
    opener = hit;
  } else {
    opener = hit.querySelector('.p-title .hit');
  }
  openInfo(hit.dataset.info);
}

export function initInfo(stage) {
  panel = document.getElementById('info');
  stage.addEventListener('click', onStageClick);
  panel.querySelector('#info-close').addEventListener('click', closeInfo);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeInfo();
  });
  const fromHash = () => {
    const match = HASH.exec(window.location.hash);
    if (match) openInfo(match[1], { focusTitle: false, fromHash: true });
  };
  window.addEventListener('hashchange', fromHash);
  onLanguageChange(() => {
    if (currentId) fill(currentId);
  });
  fromHash();
}
