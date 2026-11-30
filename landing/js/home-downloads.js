// Download buttons of the platform panels, fed by ../downloads.json (one or
// more entries per platform, for example one per architecture).
// An entry without a file shows a calm, inactive "Coming soon"; a platform
// that is not in the first release shows that instead. Only same-origin
// relative links are accepted, so the page never points at another host.
import { t, onLanguageChange } from './i18n.js';

const FIRST_RELEASE = ['linux', 'macos', 'android'];
// A download link is a relative path inside this site: segments of letters,
// digits, dot, dash and underscore, none starting with a dot. No scheme, no
// leading slash (so no protocol-relative host), no backslash, no percent-encoding, no spaces.
export const SAFE_LINK = /^[A-Za-z0-9_][A-Za-z0-9._-]*(?:\/[A-Za-z0-9_][A-Za-z0-9._-]*)*$/;
const SHA256 = /^[0-9a-f]{64}$/;
let entries = new Map();
let lastTarget = null;
let lastPlatform = null;

export async function loadDownloads() {
  try {
    const response = await fetch('downloads.json', { credentials: 'same-origin' });
    if (!response.ok) return;
    const data = await response.json();
    entries = new Map();
    for (const entry of data.platforms || []) {
      entries.set(entry.platform, [...(entries.get(entry.platform) || []), entry]);
    }
  } catch {
    entries = new Map();
  }
}

// The resolved address must stay on this page's origin and below its directory.
export function sameSiteHref(href, base = window.location.href) {
  if (typeof href !== 'string' || !SAFE_LINK.test(href)) return null;
  let url;
  try {
    url = new URL(href, base);
  } catch {
    return null;
  }
  const page = new URL(base);
  const directory = page.pathname.slice(0, page.pathname.lastIndexOf('/') + 1);
  if (url.origin !== page.origin || !url.pathname.startsWith(directory)) return null;
  return url.href;
}

function published(entry) {
  return Boolean(entry && sameSiteHref(entry.href) && SHA256.test(entry.sha256 || '') && entry.version && entry.size);
}

function icon() {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', 'img/home-icons.svg#i-download');
  svg.append(use);
  return svg;
}

function inactive(text) {
  const button = document.createElement('a');
  button.className = 'dl-btn';
  button.setAttribute('role', 'link');
  button.setAttribute('aria-disabled', 'true');
  button.textContent = text;
  return button;
}

function active(entry) {
  const link = document.createElement('a');
  link.className = 'dl-btn';
  link.href = sameSiteHref(entry.href);
  link.setAttribute('download', '');
  link.append(icon(), document.createTextNode(`${t('ui.download')} · ${entry.name || entry.platform}`));
  const meta = document.createElement('p');
  meta.className = 'dl-meta';
  meta.textContent = t('ui.fileMeta', { version: entry.version, size: entry.size });
  const sha = document.createElement('p');
  sha.className = 'dl-meta';
  sha.textContent = t('ui.sha', { sha: entry.sha256 });
  return [link, meta, sha];
}

export function renderDownload(target, platform) {
  lastTarget = target;
  lastPlatform = platform || null;
  target.replaceChildren();
  if (!platform) {
    target.hidden = true;
    return;
  }
  target.hidden = false;
  if (!FIRST_RELEASE.includes(platform)) {
    target.append(inactive(t('ui.notFirst')));
    return;
  }
  const ready = (entries.get(platform) || []).filter(published);
  if (ready.length) ready.forEach((entry) => target.append(...active(entry)));
  else target.append(inactive(t('ui.soon')));
}

onLanguageChange(() => {
  if (lastTarget && lastPlatform) renderDownload(lastTarget, lastPlatform);
});
