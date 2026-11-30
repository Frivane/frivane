// Entry point. Without JavaScript the page shows English text and the static
// 2D diagram; with it, the page is translated and the diagram becomes interactive.
import { initI18n } from './i18n.js';
import { initScheme } from './scheme-ui.js';

document.documentElement.classList.add('js');

const translated = await initI18n();
if (translated) {
  initScheme(document.getElementById('scheme-figure'));
}
