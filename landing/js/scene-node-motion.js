// What the nodes do at each step, in code (they replace the keyframed clips
// of the earlier model file): the phone's screen wakes when the story starts,
// the observer turns to what the step is about (the passing traffic, the
// server it probes, the lane it closes), the site card brightens when it
// answers a probe, the client closes its shield on a drop, and at the last
// step a key turns beside the server to mark whose server it is. Levels ease
// in and out; a still frame (reduced motion) shows them at their goal.
import { BoxGeometry, CapsuleGeometry, Group, Mesh, Quaternion, TorusGeometry, Vector3 } from './scene-three.js';
import { PALETTE } from './scene-materials.js';
import { lit, setTone } from './scene-shaders.js';

const EASE = 5; // per second
const FORWARD = new Vector3(0, 0, 1);

export function buildKey() {
  const group = new Group();
  const material = lit(PALETTE.green, 3.0);
  const bow = new Mesh(new TorusGeometry(0.11, 0.026, 10, 40), material);
  const shaft = new Mesh(new CapsuleGeometry(0.022, 0.3, 4, 8), material);
  shaft.rotation.z = Math.PI / 2;
  shaft.position.x = 0.26;
  group.add(bow, shaft);
  for (const x of [0.32, 0.4]) {
    const tooth = new Mesh(new BoxGeometry(0.035, 0.08, 0.035), material);
    tooth.position.set(x, -0.05, 0);
    group.add(tooth);
  }
  group.scale.setScalar(0.001);
  return group;
}

function approach(value, goal, dt, still) {
  if (still || !dt) return still ? goal : value;
  return value + (goal - value) * (1 - Math.exp(-dt * EASE));
}

// Where the observer looks, in the coordinates of the gate's group.
function lookTarget(view, layout) {
  const { points, curves, marks } = layout;
  const at = (point) => point.clone().sub(points.dpi);
  if (view.mode === 'probe') return at(points.server);
  if (view.mode === 'switch') return at(curves.laneQuic.getPointAt(marks.laneQuic.dpi));
  if (view.mode === 'break') return at(points.client);
  return at(curves.main.getPointAt(marks.main.dpi)); // the traffic passing through the gate
}

export function createNodeMotion(nodes) {
  const level = { wake: 0, shield: 0, key: 0, answer: 0 };
  const goal = { wake: 1, shield: 0, key: 0 };
  const turn = new Quaternion();
  const direction = new Vector3();
  let target = new Vector3(0, -1, 0);
  let lastStep = 0;
  return {
    style(view, layout) {
      if (view.step === 1 && lastStep !== 1) level.wake = 0;
      lastStep = view.step;
      goal.shield = view.mode === 'break' ? 1 : 0;
      goal.key = view.mode === 'server' ? 1 : 0;
      target = lookTarget(view, layout);
      nodes.key.position.copy(layout.points.server).add(new Vector3(0.78, 0.62, 0.35));
    },
    animate({ info, t, dt, still }) {
      for (const name of ['wake', 'shield', 'key']) level[name] = approach(level[name], goal[name], dt, still);
      level.answer = approach(level.answer, Math.max(info.answer || 0, info.reply || 0), dt * 2, still);
      setTone(nodes.device.screenMaterial, 0xffffff, 0.35 + 1.25 * level.wake);
      const client = nodes.client;
      client.shield.visible = level.shield > 0.02;
      client.shield.scale.setScalar(0.55 + 0.45 * level.shield);
      client.shieldMat.uniforms.level.value = 0.7 * level.shield;
      client.shieldMat.uniforms.time.value = t;
      nodes.key.scale.setScalar(Math.max(level.key, 0.001));
      nodes.key.visible = level.key > 0.02;
      nodes.key.rotation.set(t * 1.4, 0, 0);
      nodes.server.card.material.opacity = 0.22 + 0.45 * level.answer;
      const eye = nodes.dpi.eye;
      direction.copy(target).sub(eye.position).normalize();
      turn.setFromUnitVectors(FORWARD, direction);
      if (still || !dt) eye.quaternion.copy(turn);
      else eye.quaternion.slerp(turn, 1 - Math.exp(-dt * 4));
    },
  };
}
