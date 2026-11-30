// The data stream: a few hundred small light streaks drawn as one instanced
// mesh (one draw call). scene-flow-plan.js says where each one is; here they
// are placed on the curves, turned along the path, coloured and, inside the
// tunnel between client and server, spread around its axis in a slow spiral.
import {
  AdditiveBlending, BoxGeometry, Color, DynamicDrawUsage, InstancedMesh, Matrix4, MeshBasicMaterial, Quaternion, Vector3,
} from './scene-three.js';
import { PALETTE } from './scene-materials.js';
import { makeParticles, planFlow } from './scene-flow-plan.js';

const COUNT = 240;
const SAMPLES = 160;
const TUNNEL_RADIUS = 0.1;
const TONES = {
  app: [PALETTE.white, 0.55], tunnel: [PALETTE.cyan, 1], geneva: [PALETTE.green, 1], own: [PALETTE.green, 1],
  quic: [PALETTE.cyanSoft, 1], h2: [PALETTE.green, 1], blocked: [PALETTE.red, 1.2],
};
const AXIS_X = new Vector3(1, 0, 0);
const UP = new Vector3(0, 0, 1);

// Points and tangents of a curve, evenly spaced along its length.
function sampleCurve(curve) {
  const points = [];
  const tangents = [];
  for (let i = 0; i < SAMPLES; i += 1) {
    points.push(curve.getPointAt(i / (SAMPLES - 1)));
    tangents.push(curve.getTangentAt(i / (SAMPLES - 1)).normalize());
  }
  return { points, tangents };
}

function lookup(table, u, point, tangent) {
  const x = Math.min(Math.max(u, 0), 1) * (SAMPLES - 1);
  const i = Math.min(Math.floor(x), SAMPLES - 2);
  const k = x - i;
  point.lerpVectors(table.points[i], table.points[i + 1], k);
  tangent.lerpVectors(table.tangents[i], table.tangents[i + 1], k).normalize();
}

function sharesOf(marks) {
  const span = marks.internet - marks.device;
  const share = (id) => (marks[id] - marks.device) / span;
  return { client: share('client'), dpi: share('dpi'), server: share('server'), from: marks.device, span };
}

export function createFlow() {
  const material = new MeshBasicMaterial({ transparent: true, blending: AdditiveBlending, depthWrite: false, toneMapped: false });
  const mesh = new InstancedMesh(new BoxGeometry(1, 1, 1), material, COUNT);
  mesh.instanceMatrix.setUsage(DynamicDrawUsage);
  mesh.frustumCulled = false;
  mesh.setColorAt(0, new Color());
  const particles = makeParticles(COUNT);
  const tones = Object.fromEntries(Object.entries(TONES).map(([name, [hex, gain]]) => [name, new Color(hex).multiplyScalar(gain)]));
  const tmp = { a: new Vector3(), b: new Vector3(), ta: new Vector3(), tb: new Vector3(), n: new Vector3(), m: new Vector3() };
  const matrix = new Matrix4();
  const turn = new Quaternion();
  const size = new Vector3();
  const color = new Color();
  let tables = null;

  function setLayout(layout) {
    const { curves, marks } = layout;
    tables = {
      main: sampleCurve(curves.main), quic: sampleCurve(curves.laneQuic), h2: sampleCurve(curves.laneH2),
      shares: { main: sharesOf(marks.main), lanes: sharesOf(marks.laneQuic) },
    };
  }

  // Place particle i from its plan entry; returns false when it is not drawn.
  function place(i, entry, switching, time) {
    if (!entry || entry.fade <= 0.02) return false;
    const shares = switching ? tables.shares.lanes : tables.shares.main;
    const u = shares.from + entry.f * shares.span;
    const { a, b, ta, tb, n, m } = tmp;
    lookup(switching ? tables.quic : tables.main, u, a, ta);
    if (switching && entry.w > 0) {
      lookup(tables.h2, u, b, tb);
      a.lerp(b, entry.w);
      ta.lerp(tb, entry.w).normalize();
    }
    const p = particles[i];
    const inside = entry.f > shares.client && entry.f < shares.server && entry.tone !== 'blocked';
    const radius = (inside ? TUNNEL_RADIUS : 0.025) * p.radius;
    const angle = p.angle + time * 1.7;
    n.crossVectors(ta, UP).normalize();
    m.crossVectors(ta, n);
    a.addScaledVector(n, Math.cos(angle) * radius).addScaledVector(m, Math.sin(angle) * radius);
    turn.setFromUnitVectors(AXIS_X, ta);
    const length = entry.tone === 'blocked' ? 0.05 : 0.11;
    size.set(length * p.size, 0.028 * p.size, 0.028 * p.size);
    mesh.setMatrixAt(i, matrix.compose(a, turn, size));
    mesh.setColorAt(i, color.copy(tones[entry.tone]).multiplyScalar(entry.fade));
    return true;
  }

  function update(view, time) {
    if (!tables) return;
    const switching = view.mode === 'switch';
    const shares = switching ? tables.shares.lanes : tables.shares.main;
    const plan = planFlow(view, particles, time, shares);
    let shown = 0;
    plan.forEach((entry, i) => {
      if (!place(i, entry, switching, time)) mesh.setMatrixAt(i, matrix.makeScale(0, 0, 0));
      else shown += 1;
    });
    mesh.visible = shown > 0;
    mesh.instanceMatrix.needsUpdate = true;
    mesh.instanceColor.needsUpdate = true;
  }

  function dispose() {
    mesh.geometry.dispose();
    material.dispose();
    mesh.dispose();
  }

  return { mesh, setLayout, update, dispose };
}
