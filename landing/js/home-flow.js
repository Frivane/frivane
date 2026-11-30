// Packets running along the traffic flow: from the applications through the
// client and the transformation steps to the DPI barrier. Plain packets flash
// red at the barrier and fade; packets in the tunnel pass, turn green and go
// on to your server and the internet. Coordinates are those of the flow
// panel (viewBox 0 0 1642 190).
const NS = 'http://www.w3.org/2000/svg';
const START_X = 200;
const BARRIER_X = 1040;
const END_X = 1580;
const LINE_Y = 104;
const SPEED = 250; // px per second
const SPAWN_MS = 300;
const BLOCKED_SHARE = 0.3;

let layer;
let packets = [];
let last = 0;
let sinceSpawn = 0;
let frame = 0;
let active = false;

function gradient(defs, id, color) {
  const grad = document.createElementNS(NS, 'radialGradient');
  grad.id = id;
  for (const [offset, opacity] of [[0, 0.95], [0.35, 0.55], [1, 0]]) {
    const stop = document.createElementNS(NS, 'stop');
    stop.setAttribute('offset', String(offset));
    stop.setAttribute('stop-color', color);
    stop.setAttribute('stop-opacity', String(opacity));
    grad.append(stop);
  }
  defs.append(grad);
}

function spawn() {
  const group = document.createElementNS(NS, 'g');
  const halo = document.createElementNS(NS, 'circle');
  halo.setAttribute('r', '8');
  halo.setAttribute('fill', 'url(#pk-cyan)');
  const core = document.createElementNS(NS, 'circle');
  core.setAttribute('r', '2.4');
  core.setAttribute('fill', '#eaffff');
  group.append(halo, core);
  layer.append(group);
  const lane = [-5, 0, 5][Math.floor(Math.random() * 3)];
  packets.push({ group, halo, x: START_X, y: LINE_Y + lane, blocked: Math.random() < BLOCKED_SHARE, state: 'run', age: 0 });
}

function advance(packet, dt) {
  if (packet.state === 'burst') {
    packet.age += dt;
    const k = Math.min(packet.age / 0.6, 1);
    packet.halo.setAttribute('r', String(8 + k * 14));
    packet.group.setAttribute('opacity', String(1 - k));
    return k < 1;
  }
  packet.x += SPEED * dt;
  if (packet.x >= BARRIER_X - 4 && packet.blocked) {
    packet.x = BARRIER_X - 4;
    packet.state = 'burst';
    packet.halo.setAttribute('fill', 'url(#pk-red)');
  } else if (packet.x >= BARRIER_X && packet.halo.dataset.tone !== 'green') {
    packet.halo.dataset.tone = 'green';
    packet.halo.setAttribute('fill', 'url(#pk-green)');
  }
  const fade = packet.x > END_X - 60 ? Math.max(0, (END_X - packet.x) / 60) : 1;
  packet.group.setAttribute('opacity', fade.toFixed(2));
  packet.group.setAttribute('transform', `translate(${packet.x.toFixed(1)} ${packet.y})`);
  return packet.x < END_X;
}

function loop(now) {
  const dt = Math.min((now - (last || now)) / 1000, 0.05);
  last = now;
  sinceSpawn += dt * 1000;
  if (sinceSpawn >= SPAWN_MS) {
    sinceSpawn = 0;
    spawn();
  }
  packets = packets.filter((packet) => advance(packet, dt) || (packet.group.remove(), false));
  frame = requestAnimationFrame(loop);
}

export function setFlowRunning(on) {
  if (on === active || !layer) return;
  active = on;
  if (on) {
    last = 0;
    frame = requestAnimationFrame(loop);
  } else {
    cancelAnimationFrame(frame);
  }
}

export function initFlow(svg) {
  layer = svg;
  const defs = document.createElementNS(NS, 'defs');
  gradient(defs, 'pk-cyan', '#4fe6ff');
  gradient(defs, 'pk-green', '#5bff8f');
  gradient(defs, 'pk-red', '#ff3355');
  svg.append(defs);
}
