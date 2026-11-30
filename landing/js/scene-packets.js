// Moving packets. Each scene mode is a small "plan" that says, for a moment
// in time, which packet shapes sit where on which curve. The plans are
// illustrative: they show what happens, not real rates, sizes or timings.
// Between the client and the server a packet has its carrier's shape; before
// and after that stretch it is plain app data.
import { Group, Vector3 } from './scene-three.js';
import { shapeStyles, seeThrough } from './scene-packet-styles.js';

const POOL_SIZE = 24;
// The switching step's cycle (seconds): HTTP/3 flows, is closed at `block`,
// and the client turns to HTTP/2 at `turn`. Shared with the particle stream.
export const SWITCH = { period: 9, block: 2.5, turn: 3.5 };
const SWITCH_PERIOD = SWITCH.period;
const FLASH_SPAN = 0.025; // how close to a node a packet lights it up (share of the path)
const XRAY_SPAN = 0.05; // at the inspection step a packet this close to the DPI is shown see-through
const DOCK_SPAN = 0.022; // a packet is hidden this close to the client and full size at twice that
const ALONG = new Set(['https', 'quic', 'geneva']); // shapes whose long axis follows the path
const AXIS_X = new Vector3(1, 0, 0);
const lerp = (a, b, f) => a + (b - a) * f;
const clamp01 = (v) => Math.min(Math.max(v, 0), 1);

function cycle(count, time, speed) {
  const out = [];
  for (let i = 0; i < count; i += 1) out.push((((time * speed + i / count) % 1) + 1) % 1);
  return out;
}

function carrierStyle(carrier) {
  return carrier === 'geneva' ? 'geneva' : 'https';
}

function genevaFlow(time, m, inspect) {
  const entries = [];
  for (const f of cycle(5, time, 0.085)) {
    const u = lerp(m.device, m.internet, f);
    entries.push({ style: 'geneva', curve: 'main', u, core: inspect });
    entries.push({ style: 'geneva', curve: 'main', u: Math.max(m.device, u - 0.016), follower: true });
  }
  const end = m.dpi + 0.07;
  for (const f of cycle(3, time + 0.7, 0.12)) {
    const u = lerp(m.client, end, f);
    const fade = u > m.dpi ? 1 - (u - m.dpi) / (end - m.dpi) : 1;
    entries.push({ style: 'decoy', curve: 'main', u, scale: Math.max(fade, 0) });
  }
  return entries;
}

// A preview carrier (still in development) has no data path, so nothing flows.
function carrierFlow(view, time, marks) {
  if (view.preview) return [];
  const m = marks.main;
  const inspect = view.mode === 'inspect';
  if (view.carrier === 'geneva') return genevaFlow(time, m, inspect);
  return cycle(7, time, 0.095)
    .map((f) => ({ style: 'https', curve: 'main', u: lerp(m.device, m.internet, f), core: inspect }));
}

function probeFlow(view, time, marks, still) {
  const entries = carrierFlow(view, time, marks).map((e) => ({ ...e, scale: (e.scale ?? 1) * 0.75 }));
  if (still) {
    entries.push({ style: 'probe', curve: 'probe', u: 0.32 }, { style: 'page', curve: 'probe', u: 0.74 });
    return { entries, reply: 1, answer: 0.6 };
  }
  const phase = (time * 0.2) % 1;
  if (phase < 0.5) entries.push({ style: 'probe', curve: 'probe', u: phase * 2 });
  else entries.push({ style: 'page', curve: 'probe', u: 1 - (phase - 0.5) * 2 });
  // answer: how far the site's answering gesture has run (0..1, from the probe's arrival).
  const answer = phase < 0.47 ? 0 : Math.min(1, (phase - 0.47) / 0.34);
  return { entries, reply: phase < 0.5 ? 0 : Math.max(0, 1 - (phase - 0.5) * 4), answer };
}

function quicPacket(q, f, phase) {
  const u = lerp(q.device, q.internet, f);
  if (phase < SWITCH.block) return { style: 'quic', curve: 'laneQuic', u };
  const fade = Math.max(0.35, 1 - (phase - SWITCH.block));
  if (u > q.dpi - 0.025 && u < q.dpi + 0.08) return { style: 'quic', curve: 'laneQuic', u: q.dpi - 0.025, scale: fade };
  return u < q.dpi ? { style: 'quic', curve: 'laneQuic', u, scale: fade } : null;
}

// HTTP/3 (QUIC) flows, the path is closed at the DPI, the client moves to HTTP/2.
function switchFlow(time, marks, still) {
  const phase = still ? 8 : time % SWITCH_PERIOD;
  const q = marks.laneQuic;
  const h = marks.laneH2;
  const entries = [];
  if (phase < SWITCH.turn) {
    for (const f of cycle(6, time, 0.1)) {
      const entry = quicPacket(q, f, phase);
      if (entry) entries.push(entry);
    }
  } else if (still) {
    entries.push({ style: 'quic', curve: 'laneQuic', u: q.dpi - 0.025, scale: 0.6 });
  }
  if (phase >= SWITCH.turn) {
    const head = Math.min(1, (phase - SWITCH.turn) * 0.25);
    for (const f of cycle(7, time, 0.1)) {
      if (still || f <= head) entries.push({ style: 'https', curve: 'laneH2', u: lerp(h.device, h.internet, f) });
    }
  }
  return { entries, blocked: phase >= SWITCH.block, quicActive: phase < SWITCH.turn };
}

function breakFlow(view, time, marks) {
  const m = marks.main;
  const stop = m.client + 0.02;
  const fadeNear = (f) => (f > 0.75 ? Math.max(0, (1 - f) / 0.25) : 1);
  const style = carrierStyle(view.carrier);
  const entries = cycle(5, time, 0.12).map((f) => ({ style, curve: 'main', u: lerp(m.device, stop, f), scale: fadeNear(f) }));
  const d = (time * 0.15 + 0.4) % 1;
  entries.push({ style: 'dns', curve: 'main', u: lerp(m.device, stop, d), scale: fadeNear(d), asIs: true });
  return entries;
}

function planFor(view, time, marks, still) {
  switch (view.mode) {
    case 'probe': return probeFlow(view, time, marks, still);
    case 'switch': return switchFlow(time, marks, still);
    case 'break': return { entries: breakFlow(view, time, marks) };
    default: return { entries: carrierFlow(view, time, marks) };
  }
}

// How strongly a passing packet lights up each node (0..1), and the packet
// nearest to the DPI (what its eye follows at the inspection step).
function passing(entries, layout) {
  const flash = { client: 0, dpi: 0, server: 0 };
  let nearest = null;
  let gap = 0.16;
  for (const entry of entries) {
    const marks = layout.marks[entry.curve];
    if (!marks || entry.follower) continue;
    for (const id of Object.keys(flash)) {
      flash[id] = Math.max(flash[id], 1 - Math.abs(entry.u - marks[id]) / FLASH_SPAN);
    }
    const distance = Math.abs(entry.u - marks.dpi + 0.02);
    if (distance < gap) {
      gap = distance;
      nearest = entry;
    }
  }
  const near = nearest ? layout.curves[nearest.curve].getPointAt(clamp01(nearest.u)) : null;
  return { flash, near };
}

function createPool(group) {
  const pool = [];
  for (let i = 0; i < POOL_SIZE; i += 1) {
    const holder = new Group();
    holder.visible = false;
    group.add(holder);
    pool.push({ holder, variants: new Map(), shown: null });
  }
  return pool;
}

export function createPackets() {
  const group = new Group();
  const pool = createPool(group);
  const tangent = new Vector3();
  let styles = shapeStyles();
  let clear = new Map(); // see-through copies of materials, by original

  function variant(slot, style, xray) {
    const key = xray ? `${style}+core` : style;
    let object = slot.variants.get(key);
    if (!object) {
      object = styles.make(style);
      if (xray) {
        seeThrough(object, clear);
        object.add(styles.make('core'));
      }
      slot.variants.set(key, object);
      slot.holder.add(object);
    }
    if (slot.shown !== object) {
      if (slot.shown) slot.shown.visible = false;
      object.visible = true;
      slot.shown = object;
    }
    return object;
  }

  function place(slot, entry, layout, time, index) {
    const marks = layout.marks[entry.curve];
    const curve = layout.curves[entry.curve];
    const u = clamp01(entry.u);
    const wrapped = !marks || entry.asIs || (u >= marks.client && u <= marks.server);
    const style = wrapped ? entry.style : 'app';
    const xray = Boolean(entry.core && marks && wrapped && Math.abs(u - marks.dpi) < XRAY_SPAN);
    const object = variant(slot, style, xray);
    curve.getPointAt(u, slot.holder.position);
    slot.holder.quaternion.identity();
    if (ALONG.has(style)) {
      slot.holder.quaternion.setFromUnitVectors(AXIS_X, curve.getTangentAt(u, tangent).normalize());
      object.rotation.set(time * 1.2 + index, 0, 0);
    } else if (style === 'page') object.rotation.set(0, 0, 0);
    else object.rotation.set(time * 0.7 + index, time * 0.5, 0);
    // Hidden inside the client's body, then growing as it leaves the selector.
    const inside = marks ? clamp01((Math.abs(u - marks.client) - DOCK_SPAN) / DOCK_SPAN) : 1;
    const scale = (entry.scale ?? 1) * inside;
    slot.holder.scale.setScalar(Math.max(scale, 0.001));
    slot.holder.visible = scale > 0.03;
  }

  function update(view, layout, time, still) {
    const plan = planFor(view, time, layout.marks, still);
    const entries = plan.entries.slice(0, POOL_SIZE);
    entries.forEach((entry, i) => place(pool[i], entry, layout, time, i));
    for (let i = entries.length; i < POOL_SIZE; i += 1) pool[i].holder.visible = false;
    const { flash, near } = passing(view.mode === 'break' ? [] : entries, layout);
    return {
      flash, near, reply: plan.reply ?? 0, answer: plan.answer ?? 0, blocked: Boolean(plan.blocked), quicActive: plan.quicActive !== false,
    };
  }

  function reset(next) {
    for (const slot of pool) {
      slot.holder.clear();
      slot.variants.clear();
      slot.shown = null;
    }
    clear.forEach((material) => material.dispose());
    clear = new Map();
    styles.dispose();
    styles = next;
  }

  return {
    group,
    update,
    dispose: () => reset({ dispose() {} }),
  };
}
