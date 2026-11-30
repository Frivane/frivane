// Pointing at a node (or tapping it on a touch screen) lights it up: its halo
// brightens and its label is marked. Picking is done on the screen: the node
// whose centre is nearest to the pointer, within a radius that follows how
// large the node appears. A drag that turns the scene does not pick.
import { Vector3 } from './scene-three.js';

const PICK_RADIUS = 1.1; // in scene units around a node's centre
const TAP_HOLD = 2500; // ms a tapped node stays lit

export function attachHover(stage, onChange) {
  const state = { pointer: null, hot: null, until: 0, down: null };
  const projected = new Vector3();
  const edge = new Vector3();

  function onMove(event) {
    if (event.pointerType === 'touch') return;
    const box = stage.getBoundingClientRect();
    state.pointer = event.buttons ? null : { x: event.clientX - box.left, y: event.clientY - box.top };
    onChange();
  }

  function onLeave() {
    state.pointer = null;
    onChange();
  }

  function onDown(event) {
    state.down = { x: event.clientX, y: event.clientY };
  }

  function onUp(event) {
    const start = state.down;
    state.down = null;
    if (event.pointerType !== 'touch' || !start || Math.hypot(event.clientX - start.x, event.clientY - start.y) > 8) return;
    const box = stage.getBoundingClientRect();
    state.pointer = { x: event.clientX - box.left, y: event.clientY - box.top, tap: true };
    state.until = performance.now() + TAP_HOLD;
    onChange();
  }

  stage.addEventListener('pointermove', onMove);
  stage.addEventListener('pointerleave', onLeave);
  stage.addEventListener('pointerdown', onDown);
  stage.addEventListener('pointerup', onUp);

  // Which node is under the pointer: { id } or null. points: layout.points.
  function pick(camera, root, points, width, height) {
    if (state.pointer?.tap && performance.now() > state.until) state.pointer = null;
    if (!state.pointer) return null;
    let best = null;
    let bestDistance = Infinity;
    for (const [id, point] of Object.entries(points)) {
      projected.copy(point).applyMatrix4(root.matrixWorld).project(camera);
      edge.copy(point).addScalar(PICK_RADIUS * 0.577).applyMatrix4(root.matrixWorld).project(camera);
      const x = (projected.x + 1) * 0.5 * width;
      const y = (1 - projected.y) * 0.5 * height;
      const reach = Math.hypot((edge.x - projected.x) * 0.5 * width, (edge.y - projected.y) * 0.5 * height);
      const distance = Math.hypot(x - state.pointer.x, y - state.pointer.y);
      if (distance < Math.max(reach, 28) && distance < bestDistance) {
        best = id;
        bestDistance = distance;
      }
    }
    return best;
  }

  function dispose() {
    stage.removeEventListener('pointermove', onMove);
    stage.removeEventListener('pointerleave', onLeave);
    stage.removeEventListener('pointerdown', onDown);
    stage.removeEventListener('pointerup', onUp);
  }

  return { pick, dispose, set hot(value) { state.hot = value; }, get hot() { return state.hot; } };
}
