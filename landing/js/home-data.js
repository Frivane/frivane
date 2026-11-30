// Home page registry: which group each block belongs to, where "Read more"
// leads on the detailed page, and which blocks belong together (a work-cycle
// step, the modules it uses and the traffic-flow steps it shows up in).

export const GROUP_OF = {
  brand: 'header', 'feat-auto': 'header', 'feat-adapt': 'header', 'feat-switch': 'header',
  'feat-mimic': 'header', 'feat-protect': 'header',
};

const PREFIX_GROUP = [
  ['panel-client', 'client'], ['os-', 'client'], ['laptop', 'client'], ['chk-', 'client'],
  ['panel-arch', 'arch'], ['brain', 'arch'], ['mod-', 'arch'], ['pipe-', 'arch'],
  ['panel-cycle', 'cycle'], ['cyc-', 'cycle'],
  ['panel-flow', 'flow'], ['fl-', 'flow'],
  ['panel-transports', 'transports'], ['tr-', 'transports'],
  ['panel-mimicry', 'mimicry'], ['mim-', 'mimicry'],
  ['panel-result', 'result'], ['res-', 'result'],
];

export function groupOf(id) {
  if (GROUP_OF[id]) return GROUP_OF[id];
  const match = PREFIX_GROUP.find(([prefix]) => id.startsWith(prefix));
  return match ? match[1] : 'header';
}

// "Read more" targets on the detailed page (more.html keeps the long page).
const MORE_BY_GROUP = {
  header: 'more.html#idea', client: 'more.html#platforms', arch: 'more.html#how',
  cycle: 'more.html#how', flow: 'more.html#scheme', transports: 'more.html#how',
  mimicry: 'more.html#idea', result: 'more.html#reasons',
};
const MORE_BY_ID = {
  brand: 'more.html#top', 'feat-protect': 'more.html#how', 'fl-dpi': 'more.html#why',
  'mod-geneva': 'more.html#how', 'chk-4': 'more.html#how',
};

export function moreLink(id) {
  return MORE_BY_ID[id] || MORE_BY_GROUP[groupOf(id)];
}

// The 3D diagram is the natural "more" for the traffic flow.
export function moreLabelKey(id) {
  return groupOf(id) === 'flow' ? 'ui.scheme3d' : 'ui.moreLink';
}

// Work-cycle steps and what they light up while the cycle runs.
export const CYCLE_LINKS = {
  1: ['pipe-sensors', 'fl-t1', 'feat-adapt'],
  2: ['pipe-sensors', 'pipe-analysis', 'fl-dpi'],
  3: ['brain', 'pipe-analysis', 'fl-t2', 'feat-auto'],
  4: ['mod-mimicry', 'mod-tunnel', 'mod-geneva', 'mod-direct', 'pipe-switch', 'fl-t3', 'fl-t4', 'fl-t5', 'feat-switch'],
  5: ['pipe-sensors', 'fl-relay', 'res-3'],
  6: ['pipe-learning', 'brain', 'res-5'],
};

// Pairs that belong together outside the cycle (both directions are linked).
const PAIRS = [
  ['mod-mimicry', 'fl-t3'], ['mod-mimicry', 'feat-mimic'], ['mod-mimicry', 'mim-web'],
  ['mod-tunnel', 'fl-t4'], ['mod-tunnel', 'tr-ws'], ['mod-tunnel', 'tr-grpc'], ['mod-tunnel', 'tr-masque'], ['mod-tunnel', 'tr-h23'],
  ['mod-geneva', 'tr-hybrid'], ['mod-direct', 'mod-geneva'],
  ['fl-t5', 'tr-tls'], ['fl-t2', 'tr-h23'], ['pipe-switch', 'feat-switch'], ['pipe-learning', 'brain'],
  ['fl-relay', 'feat-protect'], ['fl-aegis', 'laptop'], ['fl-dpi', 'res-1'], ['fl-t3', 'mim-web'],
  ['chk-2', 'feat-auto'], ['chk-5', 'res-5'], ['chk-4', 'fl-aegis'], ['res-2', 'feat-auto'], ['res-4', 'feat-mimic'],
];

export function relatedOf(id) {
  const related = new Set();
  for (const [a, b] of PAIRS) {
    if (a === id) related.add(b);
    if (b === id) related.add(a);
  }
  for (const [step, ids] of Object.entries(CYCLE_LINKS)) {
    if (ids.includes(id)) related.add(`cyc-${step}`);
    if (id === `cyc-${step}`) ids.forEach((other) => related.add(other));
  }
  related.delete(id);
  return [...related];
}
