// HTML labels projected onto the 3D scene. Real text (not textures) keeps
// every language crisp and selectable; the layer is hidden from assistive
// technology because the side panel carries the same information.
import { Vector3 } from './scene-three.js';

// Which point of the label sits on its anchor, as a share of its width and height.
const FRACTION = { below: [0.5, 0], above: [0.5, 1], right: [0, 0.5], left: [1, 0.5] };
const EDGE = 6; // minimum distance from the stage border, in pixels
const OUTSIDE = 1.12; // an anchor this far out of the frame (clip space) hides its label

export function createLabels(stage) {
  const layer = document.createElement('div');
  layer.className = 's-labels';
  layer.setAttribute('aria-hidden', 'true');
  stage.append(layer);
  const items = new Map();
  const projected = new Vector3();

  function element(id) {
    let item = items.get(id);
    if (!item) {
      const root = document.createElement('div');
      root.className = 's-label';
      const name = document.createElement('span');
      name.className = 's-name';
      const note = document.createElement('span');
      note.className = 's-note';
      root.append(name, note);
      layer.append(root);
      item = { root, name, note, anchor: new Vector3(), side: 'below', width: 0, height: 0 };
      items.set(id, item);
    }
    return item;
  }

  // labels: { id: {name, note, tone, minor} }; anchors: { id: {point, side} }
  function set(labels, anchors) {
    for (const [id, item] of items) {
      if (!labels[id] || !anchors[id]) item.root.hidden = true;
    }
    for (const [id, label] of Object.entries(labels)) {
      if (!anchors[id]) continue;
      const item = element(id);
      item.root.hidden = false;
      item.name.textContent = label.name;
      item.note.textContent = label.note;
      item.note.hidden = !label.note;
      item.root.dataset.tone = label.tone || '';
      item.root.classList.toggle('minor', Boolean(label.minor));
      item.root.classList.toggle('narrow', Boolean(anchors[id].narrow));
      item.anchor.copy(anchors[id].point);
      item.side = anchors[id].side;
      item.width = item.root.offsetWidth;
      item.height = item.root.offsetHeight;
    }
  }

  function update(camera, root, width, height) {
    for (const item of items.values()) {
      if (item.root.hidden) continue;
      projected.copy(item.anchor).applyMatrix4(root.matrixWorld).project(camera);
      const [fx, fy] = FRACTION[item.side] || FRACTION.below;
      // The label's corner, kept inside the stage so no text is cut off at an edge.
      const left = (projected.x + 1) * 0.5 * width - fx * item.width;
      const top = (1 - projected.y) * 0.5 * height - fy * item.height;
      const x = Math.round(Math.min(Math.max(left, EDGE), Math.max(width - item.width - EDGE, EDGE)));
      const y = Math.round(Math.min(Math.max(top, EDGE), Math.max(height - item.height - EDGE, EDGE)));
      item.root.style.transform = `translate(${x}px, ${y}px)`;
      // A node that a close camera shot leaves out of the frame takes its label with it.
      const away = Math.abs(projected.x) > OUTSIDE || Math.abs(projected.y) > OUTSIDE;
      item.root.style.visibility = projected.z > 1 || away ? 'hidden' : 'visible';
    }
  }

  // Mark the label of the node under the pointer (null: none).
  function setHot(id) {
    for (const [key, item] of items) item.root.classList.toggle('is-hot', key === id);
  }

  function dispose() {
    layer.remove();
    items.clear();
  }

  return { set, update, setHot, dispose };
}
