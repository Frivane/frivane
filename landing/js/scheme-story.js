// What the diagram shows at each step, as dictionary keys only. The wording
// stays at the level of "what and why": no parameters, thresholds, timings,
// internal names, addresses or ports.

export const CARRIERS = ['https', 'video', 'geneva'];

// Carriers that are not connected as a product data path. The diagram shows
// them only as a marked preview at step 1 and never draws a data flow for
// them; the landing contract checks that their texts say "in development".
export const IN_DEVELOPMENT = ['video'];

export function inDevelopment(carrier) {
  return IN_DEVELOPMENT.includes(carrier);
}

// mode drives the 3D scene; focus is the node the step is about.
export const STEPS = [
  { n: 1, mode: 'connect', focus: 'client' },
  { n: 2, mode: 'inspect', focus: 'dpi' },
  { n: 3, mode: 'probe', focus: 'server' },
  { n: 4, mode: 'switch', focus: 'client' },
  { n: 5, mode: 'break', focus: 'client' },
  { n: 6, mode: 'server', focus: 'server' },
];

// Automatic switching exists between HTTPS variants only, so step 4 always
// shows the HTTPS family. An in-development carrier exists only at step 1.
export function effectiveCarrier(step, carrier) {
  if (step === 4) return 'https';
  if (inDevelopment(carrier) && step !== 1) return 'https';
  return carrier;
}

export function stepInfo(step) {
  return STEPS[Math.min(Math.max(step, 1), STEPS.length) - 1];
}

export function panelKeys(step, carrier) {
  const c = effectiveCarrier(step, carrier);
  const base = `scheme.step${step}`;
  const byCarrier = step === 1 || step === 2;
  return {
    title: `${base}.title`,
    sees: byCarrier ? `scheme.carrier.${c}.sees` : `${base}.sees`,
    hidden: step === 2 ? `${base}.hidden` : null,
    real: byCarrier && inDevelopment(c) ? `scheme.carrier.${c}.real` : `${base}.real`,
    why: byCarrier ? `scheme.carrier.${c}.why` : `${base}.why`,
  };
}

function clientNote(mode, carrier) {
  if (mode === 'switch') return ['scheme.note.client.switch'];
  if (mode === 'break') return ['scheme.note.client.break'];
  return [`scheme.note.client.${carrier}`];
}

function dpiNote(mode, carrier) {
  switch (mode) {
    case 'inspect': return [`scheme.note.dpi.${carrier}`, 'scheme.note.dpi.inspect'];
    case 'probe': return ['scheme.note.dpi.probe'];
    case 'switch': return ['scheme.note.dpi.block'];
    case 'break': return ['scheme.note.dpi.break'];
    default: return [`scheme.note.dpi.${carrier}`];
  }
}

function serverNote(mode) {
  if (mode === 'probe') return ['scheme.note.server.probe'];
  if (mode === 'break') return ['scheme.note.server.break'];
  if (mode === 'server') return ['scheme.note.server.own'];
  return ['scheme.note.server.site'];
}

// Node labels for the 3D scene and the 2D fallback: { id: {name, note[], tone} }.
export function labelKeys(step, carrier) {
  const { mode, focus } = stepInfo(step);
  const c = effectiveCarrier(step, carrier);
  const tone = (id) => {
    if (mode === 'break' && (id === 'client' || id === 'server')) return 'bad';
    if (mode === 'server' && id === 'server') return 'ok';
    return id === focus ? 'focus' : '';
  };
  const labels = {
    device: { name: 'scheme.node.device', note: ['scheme.note.device'], tone: tone('device') },
    client: { name: 'scheme.node.client', note: clientNote(mode, c), tone: tone('client') },
    dpi: { name: 'scheme.node.dpi', note: dpiNote(mode, c), tone: mode === 'switch' ? 'warn' : tone('dpi') },
    server: { name: 'scheme.node.server', note: serverNote(mode), tone: tone('server') },
    internet: { name: 'scheme.node.internet', note: ['scheme.note.internet'], tone: tone('internet') },
  };
  if (c === 'video') {
    labels.sfu = { name: 'scheme.node.sfu', note: ['scheme.note.sfu'], tone: 'warn', minor: true };
  }
  if (mode !== 'switch' && mode !== 'break' && !inDevelopment(c)) {
    labels.tunnel = { name: 'scheme.note.tunnel', note: [], tone: '', minor: true };
  }
  if (mode === 'switch') {
    labels.laneQuic = { name: 'scheme.note.lane.quic', note: [], tone: 'bad', minor: true };
    labels.laneH2 = { name: 'scheme.note.lane.h2', note: [], tone: 'ok', minor: true };
  }
  if (mode === 'break') {
    labels.bypass = { name: 'scheme.note.bypass', note: [], tone: 'bad', minor: true };
  }
  return labels;
}
