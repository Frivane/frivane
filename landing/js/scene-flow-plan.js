// Where each particle of the data stream is at a moment in time, for every
// step. Pure arithmetic on time (no state), so a still frame and a moving one
// agree. The stream is illustrative: it shows that traffic flows, where it is
// stopped and how it moves to another path, not real rates or sizes.
//
// A particle is described by `f`, its share of the way from the device to the
// internet, and its lane mix `w` (0: the main or HTTP/3 lane, 1: the HTTP/2
// lane of the switching step). `tone` says how it is drawn.
import { SWITCH } from './scene-packets.js';

const FRONT_SPEED = 0.34; // how fast the switch spreads along the path (share per second)
const GLIDE = 0.35; // seconds a particle takes to move over to the other lane
const STUCK_FADE = 1.4; // seconds a stopped particle stays visible
const PILE = 0.035; // how far back stopped particles queue (share of the path)

export function makeParticles(count) {
  const list = [];
  let seed = 11;
  const random = () => {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  };
  for (let i = 0; i < count; i += 1) {
    list.push({ speed: 0.07 + random() * 0.04, offset: random(), angle: random() * Math.PI * 2, radius: 0.35 + random() * 0.65, size: 0.7 + random() * 0.6 });
  }
  return list;
}

const frac = (v) => v - Math.floor(v);

// shares: { client, dpi, server } along the path (0 = device, 1 = internet).
function stream(p, time, shares, tone) {
  const f = frac(time * p.speed + p.offset);
  return { f, w: 0, tone: f > shares.client && f < shares.server ? tone : 'app', fade: 1 };
}

// The switching step, replayed every cycle: HTTP/3 carries the stream, the
// filter closes it, the client moves the stream to HTTP/2 starting at itself;
// what reached the closed lane stops. The stream fades out at the end of a
// cycle and comes back on HTTP/3, so every replay starts the same way.
function replayFade(time) {
  const phase = time % SWITCH.period;
  return Math.min(1, phase / 0.6, (SWITCH.period - phase) / 0.7);
}

function switching(p, time, shares) {
  const f = frac(time * p.speed + p.offset);
  const born = time - f / p.speed;
  const cycle = Math.floor(time / SWITCH.period) * SWITCH.period;
  const closed = cycle + SWITCH.block;
  const turned = cycle + SWITCH.turn;
  if (born >= turned) return { f, w: 1, tone: f > shares.client && f < shares.server ? 'h2' : 'app', fade: 1 };
  const atGate = born + (shares.dpi - 0.02) / p.speed;
  const caught = (shares.client - turned * FRONT_SPEED + born * p.speed) / (p.speed - FRONT_SPEED);
  if (caught <= atGate && caught >= born) {
    const w = Math.min(Math.max((time - caught) / GLIDE, 0), 1);
    return { f, w, tone: f > shares.client && f < shares.server ? (w > 0.5 ? 'h2' : 'quic') : 'app', fade: 1 };
  }
  if (atGate >= closed && time >= atGate) {
    const late = time - atGate;
    const queue = PILE * (0.2 + 0.8 * frac(p.offset * 7));
    return { f: shares.dpi - 0.02 - queue * Math.min(late, 1), w: 0, tone: 'blocked', fade: Math.max(0, 1 - late / STUCK_FADE) };
  }
  // Through the filter before it closed: the closed connection drops it soon after.
  const dropped = atGate < closed && time > closed && f > shares.dpi ? Math.max(0, 1 - (time - closed) / 0.8) : 1;
  return { f, w: 0, tone: f > shares.client && f < shares.server ? 'quic' : 'app', fade: dropped };
}

// The drop step: app traffic reaches the client's closed shield and stops there.
function stopped(p, time, shares) {
  const travel = shares.client - 0.012;
  const span = travel / 0.75; // part of the lap is spent waiting at the shield
  const f = frac(time * p.speed * 1.6 + p.offset) * span;
  if (f <= travel) return { f, w: 0, tone: 'app', fade: 1 };
  const late = (f - travel) / (span - travel);
  return { f: travel - PILE * 0.6 * frac(p.offset * 5) * late, w: 0, tone: 'blocked', fade: 1 - late };
}

// One entry per particle: { f, w, tone, fade } or null when it is not drawn.
export function planFlow(view, particles, time, shares) {
  if (view.preview) return particles.map(() => null);
  const tone = view.mode === 'server' ? 'own' : view.carrier === 'geneva' ? 'geneva' : 'tunnel';
  return particles.map((p, i) => {
    switch (view.mode) {
      case 'switch': {
        const entry = switching(p, time, shares);
        return { ...entry, fade: entry.fade * replayFade(time) };
      }
      case 'break': return i % 3 === 0 ? null : stopped(p, time, shares);
      case 'probe': return i % 5 < 2 ? null : stream(p, time, shares, tone);
      default: return stream(p, time, shares, tone);
    }
  });
}
