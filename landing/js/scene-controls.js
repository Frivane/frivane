// Rotate the diagram with a pointer drag or the arrow keys (Home resets).
// Vertical page scrolling on touch screens stays with the browser
// (touch-action: pan-y), so only horizontal drags turn the scene.
const YAW_LIMIT = 0.5;
const PITCH_LIMIT = 0.35;
const KEY_STEP = 0.12;
const clamp = (v, limit) => Math.min(Math.max(v, -limit), limit);

export function attachControls(stage, onChange) {
  const view = { yaw: 0, pitch: 0, targetYaw: 0, targetPitch: 0, dragging: false };
  let last = null;

  function aim(dYaw, dPitch) {
    view.targetYaw = clamp(view.targetYaw + dYaw, YAW_LIMIT);
    view.targetPitch = clamp(view.targetPitch + dPitch, PITCH_LIMIT);
    onChange();
  }

  function onDown(event) {
    if (event.button !== undefined && event.button !== 0) return;
    last = { x: event.clientX, y: event.clientY };
    view.dragging = true;
    stage.setPointerCapture?.(event.pointerId);
  }

  function onMove(event) {
    if (!last) return;
    const dx = event.clientX - last.x;
    const dy = event.clientY - last.y;
    last = { x: event.clientX, y: event.clientY };
    aim(dx * 0.006, dy * 0.004);
  }

  function onUp(event) {
    last = null;
    view.dragging = false;
    stage.releasePointerCapture?.(event.pointerId);
  }

  function onKey(event) {
    const moves = { ArrowLeft: [-KEY_STEP, 0], ArrowRight: [KEY_STEP, 0], ArrowUp: [0, -KEY_STEP], ArrowDown: [0, KEY_STEP] };
    if (event.key === 'Home') {
      view.targetYaw = 0;
      view.targetPitch = 0;
      onChange();
      event.preventDefault();
    } else if (moves[event.key]) {
      aim(...moves[event.key]);
      event.preventDefault();
    }
  }

  stage.addEventListener('pointerdown', onDown);
  stage.addEventListener('pointermove', onMove);
  stage.addEventListener('pointerup', onUp);
  stage.addEventListener('pointercancel', onUp);
  stage.addEventListener('keydown', onKey);

  // Ease toward the target; with no time step (static mode) jump straight to it.
  function step(dt) {
    const k = dt ? Math.min(1, dt * 6) : 1;
    view.yaw += (view.targetYaw - view.yaw) * k;
    view.pitch += (view.targetPitch - view.pitch) * k;
    return Math.abs(view.targetYaw - view.yaw) + Math.abs(view.targetPitch - view.pitch) > 0.001;
  }

  function dispose() {
    stage.removeEventListener('pointerdown', onDown);
    stage.removeEventListener('pointermove', onMove);
    stage.removeEventListener('pointerup', onUp);
    stage.removeEventListener('pointercancel', onUp);
    stage.removeEventListener('keydown', onKey);
  }

  return { view, step, dispose };
}
