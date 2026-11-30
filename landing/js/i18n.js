// Page translation. Texts live in ../i18n/{en,es,ru}.json; the markup carries
// the English text only as the no-JavaScript and search-engine baseline, and a
// QA contract keeps it equal to en.json. Elements opt in with:
//   data-i18n="key"                      text content
//   data-i18n-vars='{"n":1}'             values for {n} placeholders
//   data-i18n-attr="aria-label:key;alt:key2"  attributes
// initI18n({ base }) picks another dictionary directory (the home page uses i18n/main/).
// The choice is stored in localStorage when available; the page works without it.

export const LANGUAGES = ['en', 'es', 'ru'];
const FALLBACK = 'en';
const STORE_KEY = 'aegis.landing.lang';

const cache = new Map();
const listeners = new Set();
let current = FALLBACK;
let dictionary = null;
let dictionaryBase = 'i18n/';

export function language() {
  return current;
}

export function t(key, vars) {
  const fallback = cache.get(FALLBACK);
  let text = (dictionary && dictionary[key]) ?? (fallback && fallback[key]) ?? key;
  if (vars) {
    text = text.replace(/\{(\w+)\}/g, (match, name) => (name in vars ? String(vars[name]) : match));
  }
  return text;
}

export function onLanguageChange(listener) {
  listeners.add(listener);
}

function readStored() {
  try {
    return window.localStorage.getItem(STORE_KEY);
  } catch {
    return null;
  }
}

function writeStored(code) {
  try {
    window.localStorage.setItem(STORE_KEY, code);
  } catch {
    // Storage can be disabled or full; the choice then lasts for this page view.
  }
}

function supported(code) {
  if (!code) return null;
  const base = String(code).toLowerCase().split('-')[0];
  return LANGUAGES.includes(base) ? base : null;
}

export function detectLanguage() {
  const fromQuery = supported(new URLSearchParams(window.location.search).get('lang'));
  if (fromQuery) return fromQuery;
  const stored = supported(readStored());
  if (stored) return stored;
  const preferred = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language];
  for (const code of preferred) {
    const match = supported(code);
    if (match) return match;
  }
  return FALLBACK;
}

async function load(code) {
  if (cache.has(code)) return cache.get(code);
  const response = await fetch(`${dictionaryBase}${code}.json`, { credentials: 'same-origin' });
  if (!response.ok) throw new Error(`dictionary ${code}: HTTP ${response.status}`);
  const data = await response.json();
  cache.set(code, data);
  return data;
}

function parseVars(element) {
  const raw = element.getAttribute('data-i18n-vars');
  if (!raw) return undefined;
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

export function applyTranslations(root = document) {
  for (const element of root.querySelectorAll('[data-i18n]')) {
    element.textContent = t(element.getAttribute('data-i18n'), parseVars(element));
  }
  for (const element of root.querySelectorAll('[data-i18n-attr]')) {
    for (const pair of element.getAttribute('data-i18n-attr').split(';')) {
      const [name, key] = pair.split(':');
      if (name && key) element.setAttribute(name.trim(), t(key.trim()));
    }
  }
}

function syncSwitcher() {
  for (const button of document.querySelectorAll('[data-lang]')) {
    button.setAttribute('aria-pressed', String(button.dataset.lang === current));
  }
}

function rememberInUrl(code) {
  const url = new URL(window.location.href);
  url.searchParams.set('lang', code);
  window.history.replaceState(window.history.state, '', url);
}

export async function setLanguage(code, { persist = false } = {}) {
  const wanted = supported(code) || FALLBACK;
  await load(FALLBACK);
  try {
    dictionary = await load(wanted);
    current = wanted;
  } catch {
    dictionary = cache.get(FALLBACK);
    current = FALLBACK;
  }
  document.documentElement.lang = current;
  applyTranslations();
  syncSwitcher();
  if (persist) {
    writeStored(current);
    rememberInUrl(current);
  }
  for (const listener of listeners) listener(current);
  return current;
}

// Returns true when dictionaries are available; false keeps the English markup.
export async function initI18n(options = {}) {
  if (options.base) dictionaryBase = options.base;
  for (const button of document.querySelectorAll('[data-lang]')) {
    button.addEventListener('click', () => setLanguage(button.dataset.lang, { persist: true }));
  }
  try {
    await setLanguage(detectLanguage());
    return true;
  } catch {
    syncSwitcher();
    return false;
  }
}
