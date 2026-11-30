// The five nodes of the path, the optional video relay and the focus ring,
// drawn in code with lit glass, dark metal and light: a phone, the AEGIS
// client as a gyroscope of light, the provider's inspection gate as an
// energy shield with an observer, the user's own server as a dark monolith
// with the ordinary page it shows, and the open internet as a sphere of
// points. Bright parts are brighter than white, so the bloom pass
// (scene-bloom.js) makes them glow.
import {
  AdditiveBlending, BufferGeometry, CanvasTexture, CapsuleGeometry, CircleGeometry, ConeGeometry, ExtrudeGeometry,
  Float32BufferAttribute, Group, Mesh, MeshStandardMaterial, Points, PointsMaterial, Shape, ShapeGeometry,
  SphereGeometry, SRGBColorSpace, TorusGeometry, Vector3,
} from './scene-three.js';
import { PALETTE } from './scene-materials.js';
import { beamMaterial, lit, setTone, shellMaterial, shieldMaterial } from './scene-shaders.js';
import { buildKey, createNodeMotion } from './scene-node-motion.js';

const NODE_GROUPS = ['device', 'client', 'dpi', 'server', 'internet', 'sfu'];

function roundedShape(width, height, radius) {
  const x = -width / 2;
  const y = -height / 2;
  const shape = new Shape();
  shape.moveTo(x + radius, y);
  shape.lineTo(x + width - radius, y);
  shape.absarc(x + width - radius, y + radius, radius, -Math.PI / 2, 0, false);
  shape.lineTo(x + width, y + height - radius);
  shape.absarc(x + width - radius, y + height - radius, radius, 0, Math.PI / 2, false);
  shape.lineTo(x + radius, y + height);
  shape.absarc(x + radius, y + height - radius, radius, Math.PI / 2, Math.PI, false);
  shape.lineTo(x, y + radius);
  shape.absarc(x + radius, y + radius, radius, Math.PI, Math.PI * 1.5, false);
  return shape;
}

function slab(width, height, depth, radius) {
  const geometry = new ExtrudeGeometry(roundedShape(width, height, radius), {
    depth, bevelEnabled: true, bevelThickness: 0.02, bevelSize: 0.02, bevelSegments: 4, curveSegments: 10,
  });
  geometry.translate(0, 0, -depth / 2);
  return geometry;
}

function flat(width, height, radius) {
  const geometry = new ShapeGeometry(roundedShape(width, height, radius), 6);
  const uv = geometry.attributes.uv;
  for (let i = 0; i < uv.count; i += 1) uv.setXY(i, uv.getX(i) / width + 0.5, uv.getY(i) / height + 0.5);
  return geometry;
}

function metal(color = 0x1b2433, roughness = 0.28) {
  return new MeshStandardMaterial({ color, metalness: 0.92, roughness });
}

// The phone's screen: a deep blue glow with a few soft interface blocks.
function screenTexture() {
  const canvas = document.createElement('canvas');
  canvas.width = 128;
  canvas.height = 256;
  const c = canvas.getContext('2d');
  const sky = c.createLinearGradient(0, 0, 0, 256);
  sky.addColorStop(0, '#0d4f9e');
  sky.addColorStop(0.55, '#0a2a5c');
  sky.addColorStop(1, '#061630');
  c.fillStyle = sky;
  c.fillRect(0, 0, 128, 256);
  c.beginPath();
  c.arc(64, 92, 26, 0, Math.PI * 2);
  c.lineWidth = 5;
  c.strokeStyle = 'rgba(120, 220, 255, 0.95)';
  c.stroke();
  c.fillStyle = 'rgba(170, 225, 255, 0.35)';
  for (const [y, w] of [[150, 84], [168, 64], [196, 96], [214, 70]]) c.fillRect(64 - w / 2, y, w, 6);
  const texture = new CanvasTexture(canvas);
  texture.colorSpace = SRGBColorSpace;
  return texture;
}

function buildDevice() {
  const group = new Group();
  const body = new Mesh(slab(0.74, 1.46, 0.05, 0.13), metal(0x222c3c, 0.22));
  const screenMaterial = lit(0xffffff, 1.6);
  screenMaterial.map = screenTexture();
  const screen = new Mesh(flat(0.66, 1.36, 0.1), screenMaterial);
  screen.position.z = 0.051;
  group.add(body, screen);
  group.rotation.set(-0.08, 0.32, 0);
  return { group, screenMaterial };
}

function buildClient() {
  const group = new Group();
  const coreMaterial = lit(PALETTE.cyan, 3.2);
  const core = new Mesh(new SphereGeometry(0.13, 24, 16), coreMaterial);
  const rimMaterial = lit(PALETTE.cyanSoft, 2.0);
  const outer = new Mesh(new TorusGeometry(0.52, 0.016, 10, 96), rimMaterial);
  const inner = new Mesh(new TorusGeometry(0.36, 0.013, 10, 80), rimMaterial);
  const shell = new Mesh(new SphereGeometry(0.62, 40, 24), shellMaterial(PALETTE.blue, 1.1, 3.0));
  const shieldMat = shieldMaterial(PALETTE.red, 3.5);
  const shield = new Mesh(new SphereGeometry(0.74, 48, 32), shieldMat);
  shield.visible = false;
  group.add(core, outer, inner, shell, shield);
  return { group, coreMaterial, rimMaterial, outer, inner, shield, shieldMat };
}

function buildEye() {
  const eye = new Group();
  const ball = new Mesh(new SphereGeometry(0.24, 32, 20), metal(0x161c26, 0.18));
  const iris = new Mesh(new TorusGeometry(0.11, 0.022, 10, 48), lit(PALETTE.amber, 3.0));
  iris.position.z = 0.205;
  const pupil = new Mesh(new SphereGeometry(0.055, 16, 12), lit(PALETTE.red, 4.0));
  pupil.position.z = 0.2;
  eye.add(ball, iris, pupil);
  return eye;
}

function buildDpi() {
  const group = new Group();
  const gate = new Group();
  const shield = shieldMaterial(PALETTE.amber, 6.5);
  const disk = new Mesh(new CircleGeometry(1.3, 96), shield);
  const ringMaterial = lit(PALETTE.amber, 1.8);
  const ring = new Mesh(new TorusGeometry(1.33, 0.035, 12, 128), ringMaterial);
  const halo = new Mesh(new TorusGeometry(1.52, 0.008, 6, 128), lit(PALETTE.amber, 1.1));
  gate.add(disk, ring, halo);
  const eye = buildEye();
  const scanMaterial = beamMaterial(PALETTE.amber, 0.0);
  const scan = new Mesh(new ConeGeometry(0.95, 1.3, 40, 1, true), scanMaterial);
  group.add(gate, eye, scan);
  return { group, gate, eye, scan, ringMaterial, shield, scanMaterial, halo };
}

function buildSite() {
  const site = new Group();
  const card = new Mesh(flat(0.86, 0.6, 0.06), lit(0xbfd8ff, 0.5, 0.22));
  const header = new Mesh(flat(0.74, 0.07, 0.03), lit(PALETTE.cyan, 2.4));
  header.position.set(0, 0.2, 0.005);
  site.add(card, header);
  for (const [y, w] of [[0.05, 0.6], [-0.05, 0.48], [-0.15, 0.54]]) {
    const row = new Mesh(flat(w, 0.035, 0.015), lit(PALETTE.white, 0.9));
    row.position.set((w - 0.74) / 2, y, 0.005);
    site.add(row);
  }
  site.position.set(0, 1.18, 0.1);
  return { site, card };
}

function buildServer() {
  const group = new Group();
  const body = new Mesh(slab(0.92, 1.52, 0.46, 0.08), metal(0x18202d, 0.32));
  const ledMaterial = lit(PALETTE.cyan, 3.0);
  for (const y of [-0.42, 0, 0.42]) {
    const slit = new Mesh(new CapsuleGeometry(0.012, 0.6, 4, 8), ledMaterial);
    slit.rotation.z = Math.PI / 2;
    slit.position.set(0, y, 0.255);
    group.add(slit);
  }
  const base = new Mesh(new TorusGeometry(0.86, 0.012, 8, 96), lit(PALETTE.cyan, 1.4));
  base.rotation.x = Math.PI / 2;
  base.position.y = -0.82;
  const { site, card } = buildSite();
  group.add(body, base, site);
  group.rotation.y = -0.35;
  return { group, ledMaterial, site, card };
}

function sphereOfPoints(count, radius) {
  const positions = [];
  const golden = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < count; i += 1) {
    const y = 1 - (2 * (i + 0.5)) / count;
    const r = Math.sqrt(1 - y * y);
    positions.push(Math.cos(golden * i) * r * radius, y * radius, Math.sin(golden * i) * r * radius);
  }
  const geometry = new BufferGeometry();
  geometry.setAttribute('position', new Float32BufferAttribute(positions, 3));
  const material = new PointsMaterial({ color: 0x8fe4ff, size: 0.045, transparent: true, depthWrite: false, blending: AdditiveBlending });
  material.color.multiplyScalar(2.2);
  return new Points(geometry, material);
}

function buildInternet() {
  const group = new Group();
  const wire = sphereOfPoints(720, 0.92);
  const glow = new Mesh(new SphereGeometry(0.9, 40, 24), shellMaterial(PALETTE.blue, 1.6, 2.2));
  const orbitMaterial = lit(PALETTE.cyanSoft, 1.5);
  const orbits = new Group();
  for (const [x, z] of [[1.2, 0.3], [-0.9, -0.5]]) {
    const orbit = new Mesh(new TorusGeometry(1.18, 0.007, 6, 160), orbitMaterial);
    orbit.rotation.set(x, 0, z);
    orbits.add(orbit);
  }
  group.add(glow, wire, orbits);
  return { group, wire, orbits };
}

function buildSfu() {
  const group = new Group();
  // Shown only as a translucent placeholder: this variant is in development.
  const ring = new Mesh(new TorusGeometry(0.4, 0.03, 10, 48), lit(PALETTE.violet, 1.2, 0.5));
  const hub = new Mesh(new SphereGeometry(0.15, 16, 12), lit(PALETTE.violet, 1.2, 0.5));
  group.add(ring, hub);
  return { group };
}

function buildHalo() {
  const material = lit(PALETTE.cyan, 1.8, 0.5);
  const halo = new Mesh(new TorusGeometry(1.05, 0.016, 8, 128), material);
  return { mesh: halo, material };
}

// Step markers used by the links: the "blocked" cross and the closed barrier.
function cross(size) {
  const material = lit(PALETTE.red, 3.2);
  const group = new Group();
  for (const angle of [Math.PI / 4, -Math.PI / 4]) {
    const bar = new Mesh(new CapsuleGeometry(size * 0.06, size * 0.8, 4, 10), material);
    bar.rotation.z = angle;
    group.add(bar);
  }
  return group;
}

function barrier() {
  const material = shieldMaterial(PALETTE.red, 3.2);
  material.uniforms.level.value = 0.7;
  return new Mesh(new CircleGeometry(0.62, 64), material);
}

// Put the nodes on the layout (local to the scene root, so no world-space
// lookAt): the gate faces along the path and the scan opens from the
// observer toward the path.
function placeNodes(nodes, layout) {
  const { points, curves, marks } = layout;
  for (const id of ['device', 'client', 'server', 'internet']) nodes[id].group.position.copy(points[id]);
  const dpi = nodes.dpi;
  dpi.group.position.copy(points.dpi);
  const tangent = curves.main.getTangentAt(marks.main.dpi).normalize();
  dpi.gate.quaternion.setFromUnitVectors(new Vector3(0, 0, 1), tangent);
  const outward = layout.outward.clone().normalize();
  dpi.eye.position.copy(outward).multiplyScalar(1.85);
  dpi.scan.position.copy(outward).multiplyScalar(1.0);
  dpi.scan.quaternion.setFromUnitVectors(new Vector3(0, 1, 0), outward);
  nodes.sfu.group.position.copy(curves.main.getPointAt(marks.main.sfu));
}

function styleNodes(nodes, view, layout) {
  const broken = view.mode === 'break';
  setTone(nodes.client.coreMaterial, broken ? PALETTE.red : PALETTE.cyan, 3.2);
  setTone(nodes.client.rimMaterial, broken ? PALETTE.red : PALETTE.cyanSoft, 2.0);
  nodes.sfu.group.visible = view.carrier === 'video'; // placeholder of the in-development variant
  nodes.server.site.visible = !broken;
  const led = broken ? PALETTE.slate : view.mode === 'server' ? PALETTE.green : PALETTE.cyan;
  setTone(nodes.server.ledMaterial, led, broken ? 1 : 3);
  nodes.dpi.scan.visible = view.mode === 'inspect';
  const halo = nodes.halo;
  halo.mesh.position.copy(layout.points[view.focus]);
  const tone = broken ? PALETTE.red : view.mode === 'server' ? PALETTE.green : PALETTE.cyan;
  setTone(halo.material, tone, 1.8);
}

function animateNodes(nodes, { info, t }) {
  const dpi = nodes.dpi;
  dpi.shield.uniforms.level.value = 0.15 + 0.85 * Math.max(info.flash.dpi || 0, 0);
  dpi.shield.uniforms.time.value = t;
  dpi.halo.rotation.z = t * 0.2;
  dpi.scanMaterial.uniforms.level.value = 0.9 + 0.5 * (0.5 + 0.5 * Math.sin(t * 3));
  const client = nodes.client;
  client.outer.rotation.set(t * 0.6, t * 0.35, 0);
  client.inner.rotation.set(Math.PI / 2 + t * 0.4, 0, t * 0.7);
  const pulse = 0.5 + 0.5 * Math.sin(t * 2.4);
  nodes.halo.mesh.scale.setScalar(1 + 0.06 * pulse);
  nodes.halo.material.opacity = 0.35 + 0.35 * pulse;
  nodes.internet.wire.rotation.y = t * 0.12;
  nodes.internet.orbits.rotation.y = -t * 0.08;
}

// The interface the scene expects from its actors.
export function createShapeActors() {
  const nodes = {
    device: buildDevice(), client: buildClient(), dpi: buildDpi(), server: buildServer(),
    internet: buildInternet(), sfu: buildSfu(), halo: buildHalo(), key: buildKey(),
  };
  const motion = createNodeMotion(nodes);
  return {
    groups: [...NODE_GROUPS.map((id) => nodes[id].group), nodes.halo.mesh, nodes.key],
    marks: { cross, barrier },
    place: (layout) => placeNodes(nodes, layout),
    style: (view, layout) => {
      styleNodes(nodes, view, layout);
      motion.style(view, layout);
    },
    animate: (frame) => {
      animateNodes(nodes, frame);
      motion.animate(frame);
    },
    dispose() {
      nodes.device.screenMaterial.map.dispose();
    },
  };
}
