// Connection lines between nodes and the step-specific markers: the tunnel
// sleeve between client and server, the two HTTPS lanes of the switching
// step, the cut and the closed direct route of the drop step, and the probing
// arc. The markers themselves (cross, barrier) come from the actors.
import {
  AdditiveBlending, BufferGeometry, CatmullRomCurve3, Group, Line, Mesh, TubeGeometry, Vector3,
} from './scene-three.js';
import { PALETTE, dashed, ghost, glow } from './scene-materials.js';

const GAP = 0.014;
const SLEEVE_RADIUS = 0.17;

function tube(curve, from, to, radius, material) {
  const points = [];
  const steps = 32;
  for (let i = 0; i <= steps; i += 1) points.push(curve.getPointAt(from + ((to - from) * i) / steps));
  const path = new CatmullRomCurve3(points);
  return new Mesh(new TubeGeometry(path, 64, radius, 8, false), material);
}

// A lit line inside a faint sleeve: the part of the path that is a tunnel.
function tunnel(curve, from, to, material, sleeve) {
  const core = tube(curve, from, to, 0.035, material);
  const cover = tube(curve, from, to, SLEEVE_RADIUS, sleeve);
  cover.renderOrder = 2;
  core.add(cover);
  return core;
}

function sleeveMaterial(color) {
  const material = ghost(color, 0.1);
  material.blending = AdditiveBlending;
  return material;
}

function dashedLine(curve, color) {
  const geometry = new BufferGeometry().setFromPoints(curve.getPoints(64));
  const object = new Line(geometry, dashed(color));
  object.computeLineDistances();
  return object;
}

function buildNetwork(layout, materials) {
  const { main } = layout.curves;
  const m = layout.marks.main;
  const sleeve = materials.netSleeve;
  return {
    local: tube(main, m.device, m.client, 0.03, materials.local),
    netA: tunnel(main, m.client, m.cut - GAP, materials.net, sleeve),
    netGap: tunnel(main, m.cut - GAP, m.cut + GAP, materials.net, sleeve),
    netB: tunnel(main, m.cut + GAP, m.server, materials.net, sleeve),
    out: tube(main, m.server, m.internet, 0.03, materials.out),
  };
}

function buildLanes(layout, materials, marks) {
  const { laneQuic, laneH2 } = layout.curves;
  const q = layout.marks.laneQuic;
  const h = layout.marks.laneH2;
  const block = marks.cross(0.62); // small enough to leave the closing jaws in view
  block.position.copy(laneQuic.getPointAt(q.dpi));
  return {
    quic: tunnel(laneQuic, q.client, q.server, materials.quic, materials.quicSleeve),
    h2: tunnel(laneH2, h.client, h.server, materials.h2, materials.h2Sleeve),
    block,
  };
}

function buildBreak(layout, marks) {
  const { main, bypass } = layout.curves;
  const m = layout.marks.main;
  const cut = marks.cross(0.7);
  cut.position.copy(main.getPointAt(m.cut));
  const bypassLine = dashedLine(bypass, PALETTE.red);
  const bypassCross = marks.cross(0.6);
  bypassCross.position.copy(bypass.getPointAt(0.5));
  const barrier = marks.barrier();
  const at = Math.min(m.client + 0.085, m.dpi);
  barrier.position.copy(main.getPointAt(at));
  barrier.quaternion.setFromUnitVectors(new Vector3(0, 0, 1), main.getTangentAt(at).normalize());
  return { cut, bypassLine, bypassCross, barrier };
}

// marks: { cross(size), barrier() } from the current actors.
export function buildLinks(layout, marks) {
  const materials = {
    local: glow(PALETTE.white, 0.5, 0.55),
    net: glow(PALETTE.cyan, 0.7, 0.9),
    netSleeve: sleeveMaterial(PALETTE.cyan),
    out: glow(PALETTE.white, 0.5, 0.55),
    quic: glow(PALETTE.cyanSoft, 0.7, 0.9),
    quicSleeve: sleeveMaterial(PALETTE.cyanSoft),
    h2: glow(PALETTE.green, 0.7, 0.9),
    h2Sleeve: sleeveMaterial(PALETTE.green),
  };
  const group = new Group();
  const network = buildNetwork(layout, materials);
  const lanes = buildLanes(layout, materials, marks);
  const broken = buildBreak(layout, marks);
  const probe = dashedLine(layout.curves.probe, PALETTE.amber);
  const parts = { ...network, laneQuic: lanes.quic, laneH2: lanes.h2, laneBlock: lanes.block, ...broken, probe };
  Object.values(parts).forEach((part) => group.add(part));
  for (const part of [parts.laneBlock, parts.cut, parts.bypassCross, parts.barrier]) {
    part.userData.size = part.scale.x;
    part.userData.grown = 1;
  }
  return { group, parts, materials };
}

function tint(material, color) {
  material.color.setHex(color);
  if (material.emissive) material.emissive.setHex(color);
}

// Which link parts are visible for a view; a preview carrier (in development)
// leaves the network path dim, because no data travels over it.
export function showLinks(links, view) {
  const { mode } = view;
  const idle = Boolean(view.preview);
  const p = links.parts;
  const switching = mode === 'switch';
  const broken = mode === 'break';
  p.netA.visible = !switching;
  p.netB.visible = !switching;
  p.netGap.visible = !switching && !broken;
  p.laneQuic.visible = switching;
  p.laneH2.visible = switching;
  p.laneBlock.visible = switching;
  for (const part of [p.cut, p.bypassCross, p.barrier]) {
    if (broken && !part.visible) part.userData.grown = 0; // grows in when the step is entered
    part.visible = broken;
  }
  p.bypassLine.visible = broken;
  p.probe.visible = mode === 'probe';
  const tone = broken ? PALETTE.red : mode === 'server' ? PALETTE.green : PALETTE.cyan;
  tint(links.materials.net, tone);
  tint(links.materials.netSleeve, tone);
  links.materials.net.opacity = idle ? 0.2 : 0.9;
  links.materials.netSleeve.opacity = idle ? 0.03 : broken ? 0.06 : 0.1;
  links.materials.out.opacity = broken || idle ? 0.2 : 0.55;
}

// Markers grow in over a moment; with no time step (static frame) they are full size.
function grow(part, shown, dt) {
  const data = part.userData;
  if (!shown) data.grown = 0;
  else data.grown = dt ? Math.min(1, data.grown + dt * 4) : 1;
  const eased = 1 - (1 - data.grown) ** 3;
  part.visible = shown;
  part.scale.setScalar(data.size * (0.3 + 0.7 * eased));
}

// Per-frame state: the lane colors of the switching step and the markers' growth.
export function animateLinks(links, view, info, dt) {
  const p = links.parts;
  const m = links.materials;
  if (view.mode === 'switch') {
    grow(p.laneBlock, info.blocked, dt);
    const quicTone = info.blocked ? PALETTE.red : PALETTE.cyanSoft;
    tint(m.quic, quicTone);
    tint(m.quicSleeve, quicTone);
    m.quic.opacity = info.quicActive ? 0.9 : 0.45;
    m.quicSleeve.opacity = info.quicActive ? 0.1 : 0.04;
    m.h2.opacity = info.quicActive ? 0.3 : 0.9;
    m.h2Sleeve.opacity = info.quicActive ? 0.03 : 0.12;
  }
  if (view.mode === 'break') {
    for (const part of [p.cut, p.bypassCross, p.barrier]) grow(part, true, dt);
  }
}
