// The 3D connection diagram. Created lazily by scheme-ui.js; draws only
// while visible, on screen and allowed to move, and renders single frames
// otherwise (reduced motion, paused, or interaction while paused). The path
// floats in front of the Earth seen from orbit (scene-earth.js, NASA
// imagery loaded after the first frame); the nodes are drawn in code
// (scene-nodes.js) and bright parts glow (scene-bloom.js). Each step has its
// own camera shot (scene-camera.js), and the traffic is a stream of
// particles (scene-flow.js) around the larger packet shapes (scene-packets.js).
import {
  ACESFilmicToneMapping, Fog, Group, PerspectiveCamera, Scene, Vector3, WebGLRenderer,
} from './scene-three.js';
import { isTall, makeLayout } from './scene-layout.js';
import { createCameraRig } from './scene-camera.js';
import { createFlow } from './scene-flow.js';
import { createGlow } from './scene-glow.js';
import { attachHover } from './scene-hover.js';
import { createShapeActors } from './scene-nodes.js';
import { createEarth } from './scene-earth.js';
import { createBloom } from './scene-bloom.js';
import { createGovernor, pickQuality } from './scene-quality.js';
import { animateLinks, buildLinks, showLinks } from './scene-links.js';
import { SWITCH, createPackets } from './scene-packets.js';
import { createLabels } from './scene-labels.js';
import { attachControls } from './scene-controls.js';
import { disposeTree } from './scene-materials.js';
import { lightScene } from './scene-light.js';

const STILL_TIME = 3.2;
// The stream's moment in a still frame of the switching step: HTTP/2 already
// carries the traffic while the last HTTP/3 particles stop at the filter.
const STILL_SWITCH_TIME = SWITCH.period * 90 + 4.4;
// Wide stage: labels alternate below/above so neighbours do not collide.
const WIDE_LABELS = {
  device: ['below', 0.85], client: ['above', 0.95], dpi: ['below', 1.5], server: ['above', 1.6], internet: ['below', 1.25],
};
const TALL_LABELS = { device: 1.0, client: 0.95, dpi: 1.5, server: 0.85, internet: 1.25 };

function anchorsFor(layout, view) {
  const { points, curves, marks, tall } = layout;
  const anchors = {};
  for (const id of Object.keys(TALL_LABELS)) {
    if (tall) {
      anchors[id] = { point: points[id].clone().add(new Vector3(TALL_LABELS[id], 0, 0)), side: 'right' };
    } else {
      const [side, offset] = WIDE_LABELS[id];
      anchors[id] = { point: points[id].clone().add(new Vector3(0, side === 'above' ? offset : -offset, 0)), side };
    }
  }
  const sfu = curves.main.getPointAt(marks.main.sfu);
  anchors.sfu = tall ? { point: sfu.add(new Vector3(0.6, 0, 0)), side: 'right' } : { point: sfu.add(new Vector3(0, -0.55, 0)), side: 'below' };
  if (view.mode === 'switch') {
    const quic = curves.laneQuic.getPointAt(tall ? (marks.laneQuic.client + marks.laneQuic.dpi) / 2 : marks.laneQuic.dpi);
    const h2 = curves.laneH2.getPointAt(tall ? (marks.laneH2.dpi + marks.laneH2.server) / 2 : marks.laneH2.dpi);
    anchors.laneQuic = { point: quic.add(tall ? new Vector3(0.8, 0, 0) : new Vector3(1.45, 0.2, 0)), side: 'right' };
    anchors.laneH2 = { point: h2.add(tall ? new Vector3(1.4, 0, 0) : new Vector3(1.45, -0.2, 0)), side: 'right' };
  }
  const span = tall ? [marks.main.client, marks.main.dpi, 0.5] : [marks.main.dpi, marks.main.server, 0.56];
  const tunnel = curves.main.getPointAt(span[0] + (span[1] - span[0]) * span[2]);
  anchors.tunnel = tall ? { point: tunnel.add(new Vector3(0.6, 0, 0)), side: 'right' } : { point: tunnel.add(new Vector3(0, -0.4, 0)), side: 'below' };
  // On a narrow stage the closed direct route runs along the left edge: a slim label beside its start.
  const bypass = curves.bypass.getPointAt(tall ? 0.24 : 0.62).addScaledVector(layout.below, tall ? 0.2 : 0.45);
  anchors.bypass = { point: bypass, side: tall ? 'left' : 'below', narrow: tall };
  return anchors;
}

function setupScene(stage, quality) {
  const renderer = new WebGLRenderer({ antialias: false, alpha: true, powerPreference: quality.power });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, quality.maxRatio));
  renderer.setClearColor(0x02050b, 1);
  renderer.toneMapping = ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.05;
  const canvas = renderer.domElement;
  canvas.className = 'scene-canvas';
  canvas.setAttribute('aria-hidden', 'true');
  stage.prepend(canvas);
  const scene = new Scene();
  scene.fog = new Fog(0x040912, 26, 70);
  const camera = new PerspectiveCamera(24, 1, 0.1, 400);
  const unlight = lightScene(scene, renderer);
  const earth = createEarth(quality.textures, (ready) => { stage.dataset.earth = ready ? 'ready' : 'plain'; });
  scene.add(earth.group);
  const root = new Group();
  scene.add(root);
  const bloom = createBloom(renderer, quality.bloom);
  return { renderer, canvas, scene, camera, root, unlight, earth, bloom };
}

// Replace the layout-dependent parts (links) and put the actors in place.
function relayout(parts, actors, previousLinks, aspect) {
  const { root } = parts;
  if (previousLinks) {
    root.remove(previousLinks.group);
    disposeTree(previousLinks.group);
  }
  const layout = makeLayout(aspect);
  actors.place(layout);
  parts.flow.setLayout(layout);
  parts.glow.setLayout(layout);
  const links = buildLinks(layout, actors.marks);
  root.add(links.group);
  return { layout, links };
}

// Continuous frames while canRun() holds; otherwise one frame per request.
function createLoop(canRun, draw) {
  let raf = 0;
  let pending = false;
  let last = 0;

  function tick(now) {
    raf = 0;
    if (!canRun()) return;
    const dt = last ? Math.min((now - last) / 1000, 0.05) : 0;
    last = now;
    draw(dt);
    raf = requestAnimationFrame(tick);
  }

  function request() {
    if (canRun()) {
      if (!raf) {
        last = 0;
        raf = requestAnimationFrame(tick);
      }
      return;
    }
    if (pending) return;
    pending = true;
    requestAnimationFrame(() => {
      pending = false;
      draw(0);
    });
  }

  function stop() {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
  }

  return { request, stop };
}

// Follow the page: stage size, on-screen visibility, tab state, context loss.
function watchStage(stage, canvas, on) {
  const resizeObserver = new ResizeObserver(on.resize);
  resizeObserver.observe(stage);
  const visibility = new IntersectionObserver((entries) => on.visible(entries.some((entry) => entry.isIntersecting)));
  visibility.observe(stage);
  document.addEventListener('visibilitychange', on.wake);
  const lost = (event) => {
    event.preventDefault();
    on.lost();
  };
  canvas.addEventListener('webglcontextlost', lost);
  return () => {
    resizeObserver.disconnect();
    visibility.disconnect();
    document.removeEventListener('visibilitychange', on.wake);
    canvas.removeEventListener('webglcontextlost', lost);
  };
}

// The node under the pointer lights its halo and its label.
function hover(parts, s) {
  const hot = parts.hover.pick(parts.camera, parts.root, s.layout.points, s.width, s.height);
  if (hot === parts.hover.hot) return;
  parts.hover.hot = hot;
  parts.labels.setHot(hot);
  parts.glow.setHot(hot);
}

// One frame: advance the story, move the camera and the actors,
// draw with the glow, then place the labels.
function drawFrame(parts, s, dt) {
  if (!s.view || !s.layout) return;
  if (s.motion) s.time += dt;
  const t = s.still ? STILL_TIME : s.time;
  const step = s.motion ? dt : 0;
  parts.controls.step(step);
  parts.cameraRig.update(step, !s.motion);
  const sway = s.motion ? Math.sin(s.time * 0.25) * 0.06 : 0;
  parts.root.rotation.set(parts.controls.view.pitch, parts.controls.view.yaw + sway, 0);
  parts.root.updateMatrixWorld();
  const info = parts.packets.update(s.view, s.layout, t, s.still);
  parts.flow.update(s.view, s.still && s.view.mode === 'switch' ? STILL_SWITCH_TIME : t);
  const frame = { view: s.view, layout: s.layout, info, t, dt: step, still: s.still };
  s.actors.animate(frame);
  parts.glow.update(frame);
  parts.earth.update(t);
  hover(parts, s);
  animateLinks(s.links, s.view, info, step);
  parts.bloom.render(parts.scene, parts.camera);
  if (s.motion && dt) parts.governor.sample(dt);
  parts.labels.update(parts.camera, parts.root, s.width, s.height);
}

function disposeScene(parts, s, stage) {
  parts.loop.stop();
  s.view = null;
  s.live = false;
  parts.unwatch();
  parts.controls.dispose();
  parts.hover.dispose();
  parts.labels.dispose();
  parts.packets.dispose();
  parts.flow.dispose();
  parts.glow.dispose();
  s.actors.dispose();
  disposeTree(parts.root);
  parts.earth.dispose();
  parts.bloom.dispose();
  parts.unlight();
  parts.renderer.dispose();
  parts.canvas.remove();
  delete stage.dataset.earth;
}

export function createScene(stage, { onFail }) {
  const quality = pickQuality();
  const parts = {
    ...setupScene(stage, quality), packets: createPackets(), labels: createLabels(stage), flow: createFlow(), glow: createGlow(),
  };
  const { renderer, camera, root } = parts;
  parts.cameraRig = createCameraRig(camera);
  const s = {
    view: null, layout: null, links: null, actors: createShapeActors(),
    width: 1, height: 1, motion: false, still: false, visible: true, time: 0, live: true,
  };
  root.add(parts.packets.group, parts.flow.mesh, parts.glow.group, ...s.actors.groups);
  const canRun = () => s.motion && s.visible && !document.hidden && Boolean(s.view && s.layout);
  const loop = createLoop(canRun, (dt) => drawFrame(parts, s, dt));
  parts.loop = loop;
  parts.controls = attachControls(stage, loop.request);
  parts.hover = attachHover(stage, loop.request);

  function applyView() {
    if (!s.view || !s.layout) return;
    showLinks(s.links, s.view);
    s.actors.style(s.view, s.layout);
    parts.cameraRig.aim(s.view.step);
    parts.labels.set(s.view.labels, anchorsFor(s.layout, s.view));
    loop.request();
  }

  function resize(force = false) {
    s.width = Math.max(stage.clientWidth, 1);
    s.height = Math.max(stage.clientHeight, 1);
    renderer.setSize(s.width, s.height, false);
    parts.bloom.setSize(s.width, s.height);
    camera.aspect = s.width / s.height;
    camera.updateProjectionMatrix();
    if (force || !s.layout || s.layout.tall !== isTall(camera.aspect)) {
      Object.assign(s, relayout(parts, s.actors, s.links, camera.aspect));
      applyView();
    }
    parts.cameraRig.layout(s.layout, s.view ? s.view.step : 1, !s.motion && Boolean(s.view));
    loop.request();
  }

  parts.unwatch = watchStage(stage, parts.canvas, {
    resize: () => resize(),
    visible: (value) => { s.visible = value; loop.request(); },
    wake: loop.request,
    lost: onFail,
  });
  // Slow machines first lose the glow, then pixels (scene-quality.js).
  parts.governor = createGovernor(renderer, parts.bloom, () => resize(true));
  resize();

  return {
    setView(view) {
      s.view = view;
      applyView();
    },
    // still: reduced-motion composition (each step shown at its explanatory moment).
    setMotion(enabled, still = false) {
      s.motion = enabled;
      s.still = still;
      loop.request();
    },
    dispose: () => disposeScene(parts, s, stage),
  };
}
