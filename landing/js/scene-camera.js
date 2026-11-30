// Camera shots: each step has its own framing (what the step is about, seen
// from its own angle); the first and the last step show the whole path. The
// camera glides between shots with a critically damped spring (it speeds up,
// then settles without overshoot). The first shot starts a little further out
// and to the side, so the diagram opens with a slow approach. A still frame
// (reduced motion) cuts straight to the shot.
import { PerspectiveCamera, Vector3 } from './scene-three.js';
import { NODE_IDS, contentPoints, framePoints } from './scene-layout.js';

const ALL = NODE_IDS;
// [nodes, curve spans, azimuth, elevation] per step: wide stage, then narrow.
const WIDE = {
  1: [ALL, [['probe', 0, 1], ['bypass', 0, 1]], 0.45, 0.26],
  2: [['client', 'dpi', 'server'], [], 0.62, 0.2],
  3: [['dpi', 'server'], [['probe', 0, 1]], 0.3, 0.3],
  4: [['client', 'dpi', 'server'], [['laneQuic', 0.3, 0.6], ['laneH2', 0.3, 0.6]], 0.55, 0.22],
  5: [['device', 'client', 'dpi'], [['bypass', 0, 0.7]], 0.32, 0.3],
  6: [ALL, [['probe', 0, 1], ['bypass', 0, 1]], 0.36, 0.24],
};
const TALL = {
  1: [ALL, [['probe', 0, 1], ['bypass', 0, 1]], 0.3, 0.3],
  2: [['client', 'dpi', 'server'], [], 0.42, 0.24],
  3: [['dpi', 'server'], [['probe', 0, 1]], 0.2, 0.32],
  4: [['client', 'dpi', 'server'], [], 0.38, 0.26],
  5: [['device', 'client', 'dpi'], [['bypass', 0, 0.5]], 0.22, 0.32],
  6: [ALL, [['probe', 0, 1], ['bypass', 0, 1]], 0.24, 0.28],
};
// A close shot never comes nearer than this share of the overview distance.
const CLOSEST = { wide: 0.62, tall: 0.78 };
const SMOOTH_TIME = 0.55; // seconds; the move settles in about three times that
const INTRO = [0.5, 0.12, 1.45]; // extra azimuth, elevation and distance factor of the opening

// One step of a critically damped spring toward `goal` (game-style smooth damp).
function damp(state, key, goal, dt) {
  const omega = 2 / SMOOTH_TIME;
  const x = omega * dt;
  const decay = 1 / (1 + x + 0.48 * x * x + 0.235 * x * x * x);
  const change = state.value[key] - goal;
  const temp = (state.velocity[key] + omega * change) * dt;
  state.velocity[key] = (state.velocity[key] - omega * temp) * decay;
  state.value[key] = goal + (change + temp) * decay;
}

function shotsFor(camera, layout) {
  const scratch = new PerspectiveCamera(camera.fov, camera.aspect, camera.near, camera.far);
  const table = layout.tall ? TALL : WIDE;
  const overview = framePoints(scratch, contentPoints(layout), table[1][2], table[1][3]).distance;
  const closest = overview * (layout.tall ? CLOSEST.tall : CLOSEST.wide);
  const shots = {};
  for (const [step, [ids, spans, azimuth, elevation]] of Object.entries(table)) {
    const { target, distance } = framePoints(scratch, contentPoints(layout, ids, spans), azimuth, elevation);
    shots[step] = { x: target.x, y: target.y, z: target.z, azimuth, elevation, distance: Math.max(distance, closest) };
  }
  return shots;
}

export function createCameraRig(camera) {
  const state = { value: null, velocity: {}, goal: null, shots: null };
  const direction = new Vector3();
  const target = new Vector3();

  function apply() {
    const v = state.value;
    target.set(v.x, v.y, v.z);
    direction.set(Math.sin(v.azimuth), v.elevation, Math.cos(v.azimuth)).normalize();
    camera.position.copy(target).addScaledVector(direction, v.distance);
    camera.lookAt(target);
    camera.updateMatrixWorld();
  }

  return {
    // New stage size or layout: recompute the shots; `cut` jumps to the goal.
    layout(layout, step, cut) {
      state.shots = shotsFor(camera, layout);
      state.goal = state.shots[step] || state.shots[1];
      if (!state.value) {
        const [az, el, far] = INTRO;
        state.value = { ...state.goal, azimuth: state.goal.azimuth + az, elevation: state.goal.elevation + el, distance: state.goal.distance * far };
      }
      if (cut) state.value = { ...state.goal };
      for (const key of Object.keys(state.goal)) state.velocity[key] = cut ? 0 : state.velocity[key] || 0;
      apply();
    },
    aim(step) {
      if (state.shots) state.goal = state.shots[step] || state.shots[1];
    },
    // dt 0 (a still or paused frame) holds the camera where it is unless `cut`.
    update(dt, cut) {
      if (!state.goal) return;
      if (cut) state.value = { ...state.goal };
      else if (dt) for (const key of Object.keys(state.goal)) damp(state, key, state.goal[key], dt);
      apply();
    },
  };
}
