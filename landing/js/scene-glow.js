// Light and depth without post-processing: soft halos behind the nodes (the
// one the step is about glows most, the others flare as traffic passes or
// when pointed at), expanding "arrival" rings where traffic reaches the
// server, and slow dust drifting through the depth of the stage. The halo and
// ring images are drawn once in code (no image file).
import {
  AdditiveBlending, BufferGeometry, CanvasTexture, Color, Float32BufferAttribute, Group, Points, PointsMaterial, Sprite,
  SpriteMaterial,
} from './scene-three.js';
import { PALETTE } from './scene-materials.js';

const HALO_SIZE = { device: 2.6, client: 2.6, dpi: 3.6, server: 2.9, internet: 3.2 };
const RINGS = 5;
const RING_LIFE = 0.9;
const DUST = 110;

function gradientTexture(stops) {
  const canvas = document.createElement('canvas');
  canvas.width = 64;
  canvas.height = 64;
  const context = canvas.getContext('2d');
  const gradient = context.createRadialGradient(32, 32, 0, 32, 32, 32);
  for (const [at, alpha] of stops) gradient.addColorStop(at, `rgba(255,255,255,${alpha})`);
  context.fillStyle = gradient;
  context.fillRect(0, 0, 64, 64);
  return new CanvasTexture(canvas);
}

function sprite(texture) {
  const material = new SpriteMaterial({ map: texture, blending: AdditiveBlending, depthWrite: false, transparent: true, toneMapped: false });
  return new Sprite(material);
}

function buildDust() {
  const positions = [];
  let seed = 23;
  const random = () => {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  };
  for (let i = 0; i < DUST; i += 1) positions.push((random() - 0.5) * 22, (random() - 0.5) * 16, (random() - 0.5) * 7 - 1.5);
  const geometry = new BufferGeometry();
  geometry.setAttribute('position', new Float32BufferAttribute(positions, 3));
  const material = new PointsMaterial({ color: 0x8fd8ff, size: 0.05, transparent: true, opacity: 0.45, depthWrite: false, blending: AdditiveBlending });
  const dust = new Points(geometry, material);
  dust.userData.base = Float32Array.from(positions);
  return dust;
}

function buildHalos(group, texture) {
  const halos = {};
  for (const id of Object.keys(HALO_SIZE)) {
    halos[id] = { sprite: sprite(texture), level: 0, color: new Color() };
    group.add(halos[id].sprite);
  }
  return halos;
}

// The dust drifts slowly sideways (wrapping around) and bobs a little.
function animateDust(dust, t) {
  const drift = dust.geometry.attributes.position;
  const base = dust.userData.base;
  for (let i = 0; i < DUST; i += 1) {
    const x = base[i * 3] + t * 0.12;
    drift.array[i * 3] = ((((x + 11) % 22) + 22) % 22) - 11;
    drift.array[i * 3 + 1] = base[i * 3 + 1] + 0.25 * Math.sin(t * 0.3 + i);
  }
  drift.needsUpdate = true;
}

function toneOf(view, id) {
  if (view.mode === 'break' && (id === 'client' || id === 'dpi')) return PALETTE.red;
  if (view.mode === 'server' && id === 'server') return PALETTE.green;
  if (id === 'dpi') return PALETTE.amber;
  return PALETTE.cyan;
}

export function createGlow() {
  const group = new Group();
  const haloTexture = gradientTexture([[0, 0.55], [0.35, 0.18], [1, 0]]);
  const ringTexture = gradientTexture([[0, 0], [0.62, 0], [0.78, 0.8], [0.86, 0.25], [1, 0]]);
  const halos = buildHalos(group, haloTexture);
  const rings = Array.from({ length: RINGS }, () => ({ sprite: sprite(ringTexture), age: RING_LIFE }));
  rings.forEach((ring) => { ring.sprite.visible = false; group.add(ring.sprite); });
  const dust = buildDust();
  group.add(dust);
  const state = { points: null, lastFlash: 0, next: 0, hot: null };

  function ping(at, color) {
    const ring = rings[state.next];
    state.next = (state.next + 1) % RINGS;
    ring.age = 0;
    ring.sprite.position.copy(at);
    ring.sprite.material.color.setHex(color);
    ring.sprite.visible = true;
  }

  function animateRings(dt) {
    for (const ring of rings) {
      if (!ring.sprite.visible) continue;
      ring.age += dt;
      const life = ring.age / RING_LIFE;
      ring.sprite.visible = life < 1;
      ring.sprite.scale.setScalar(0.8 + 2.4 * (1 - (1 - life) ** 3));
      ring.sprite.material.opacity = (1 - life) ** 2;
    }
  }

  function animateHalos({ view, info, t, dt }) {
    for (const [id, halo] of Object.entries(halos)) {
      const focus = id === view.focus ? 0.55 + 0.15 * Math.sin(t * 2.2) : 0.12;
      const flash = 0.45 * Math.max(info.flash[id] || 0, 0);
      const goal = Math.min(1, focus + flash + (state.hot === id ? 0.4 : 0));
      halo.level = dt ? halo.level + (goal - halo.level) * (1 - Math.exp(-dt * 8)) : goal;
      halo.sprite.material.color.copy(halo.color.setHex(toneOf(view, id))).multiplyScalar(halo.level);
      halo.sprite.scale.setScalar(HALO_SIZE[id] * (0.85 + 0.25 * halo.level));
    }
  }

  return {
    group,
    setLayout(layout) {
      state.points = layout.points;
      for (const [id, halo] of Object.entries(halos)) halo.sprite.position.copy(layout.points[id]);
    },
    setHot(id) {
      state.hot = id;
    },
    // frame: { view, info, t, dt, still }
    update(frame) {
      if (!state.points) return;
      animateHalos(frame);
      const arrival = frame.view.mode === 'break' ? 0 : frame.info.flash.server || 0;
      if (frame.dt && arrival > 0.85 && state.lastFlash <= 0.85) ping(state.points.server, frame.view.mode === 'server' ? PALETTE.green : PALETTE.cyan);
      state.lastFlash = arrival;
      animateRings(frame.dt);
      animateDust(dust, frame.t);
    },
    dispose() {
      haloTexture.dispose();
      ringTexture.dispose();
      group.traverse((object) => {
        object.material?.dispose();
        if (object.isPoints) object.geometry.dispose(); // sprites share three's own quad
      });
    },
  };
}
