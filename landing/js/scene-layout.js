// Where the five nodes sit and which curves join them. A wide stage lays the
// path out left to right; a narrow (phone) stage lays it out top to bottom,
// with labels to the right.
import { Box3, CatmullRomCurve3, QuadraticBezierCurve3, Vector3 } from './scene-three.js';

export const NODE_IDS = ['device', 'client', 'dpi', 'server', 'internet'];

const WIDE = {
  device: [-7.5, 0.1, 0.3], client: [-4.3, 0, 0.3], dpi: [-0.5, 0, 0.7], server: [3.4, 0, 0.4], internet: [6.5, 0.3, -0.4],
};
const TALL = {
  device: [0, 6.3, 0], client: [0.2, 3.8, 0.4], dpi: [-0.1, 0.5, 0.8], server: [0.2, -2.9, 0.4], internet: [-0.1, -5.9, -0.4],
};
const LANE_OFFSET = 0.46;
const SAMPLES = 400;

function nearestU(curve, target) {
  let best = 0;
  let bestDistance = Infinity;
  const point = new Vector3();
  for (let i = 0; i <= SAMPLES; i += 1) {
    curve.getPointAt(i / SAMPLES, point);
    const distance = point.distanceToSquared(target);
    if (distance < bestDistance) {
      bestDistance = distance;
      best = i / SAMPLES;
    }
  }
  return best;
}

function marksFor(curve, points) {
  const marks = {};
  for (const id of NODE_IDS) marks[id] = nearestU(curve, points[id]);
  return marks;
}

function pathThrough(points, dpiShift) {
  const list = NODE_IDS.map((id) => (id === 'dpi' ? points.dpi.clone().add(dpiShift) : points[id].clone()));
  return new CatmullRomCurve3(list, false, 'centripetal');
}

function arc(from, to, bulge, fromLift, toLift) {
  const start = from.clone().addScaledVector(bulge, fromLift);
  const end = to.clone().addScaledVector(bulge, toLift);
  const control = from.clone().lerp(to, 0.5).addScaledVector(bulge, fromLift + 1.25);
  return new QuadraticBezierCurve3(start, control, end);
}

export function isTall(aspect) {
  return aspect < 1.05;
}

export function makeLayout(aspect) {
  const tall = isTall(aspect);
  const table = tall ? TALL : WIDE;
  const points = Object.fromEntries(NODE_IDS.map((id) => [id, new Vector3(...table[id])]));
  const across = tall ? new Vector3(1, 0, 0) : new Vector3(0, 1, 0);
  const outward = tall ? new Vector3(-1, 0, 0) : new Vector3(0, 1, 0);
  const below = tall ? new Vector3(-1, 0, 0) : new Vector3(0, -1, 0);

  const main = pathThrough(points, new Vector3());
  const laneQuic = pathThrough(points, across.clone().multiplyScalar(LANE_OFFSET));
  const laneH2 = pathThrough(points, across.clone().multiplyScalar(-LANE_OFFSET));
  const curves = {
    main,
    laneQuic,
    laneH2,
    probe: arc(points.dpi, points.server, outward, 1.45, 1.3),
    bypass: arc(points.client, points.internet, below, 0.9, 1.1),
  };
  const marks = { main: marksFor(main, points), laneQuic: marksFor(laneQuic, points), laneH2: marksFor(laneH2, points) };
  marks.main.cut = marks.main.dpi + (marks.main.server - marks.main.dpi) * 0.6;
  marks.main.sfu = marks.main.dpi + (marks.main.server - marks.main.dpi) * 0.6;
  return { tall, points, curves, marks, across, outward, below };
}

// Points the camera must keep in view for the given nodes: their bodies and
// room for their projected labels (below/above on a wide stage, to the right
// on a narrow one), plus parts of curves: [[curve name, from u, to u], ...].
const LABEL_ROOM_WIDE = { device: -2.0, client: 2.0, dpi: -2.6, server: 2.7, internet: -2.3 };
const LABEL_ROOM_TALL = 4.0;
const LABEL_HALF_WIDTH = 1.45; // a centred label under or over a node (wide stage)
const EYE_REACH = 2.5; // the DPI's eye floats this far out from the path (scene-nodes.js)

export function contentPoints(layout, ids = NODE_IDS, spans = [['probe', 0, 1], ['bypass', 0, 1]]) {
  const points = [];
  for (const id of ids) {
    const p = layout.points[id];
    const side = layout.tall ? 0.9 : LABEL_HALF_WIDTH;
    for (const [dx, dy] of [[side, 0], [-side, 0], [0, 0.9], [0, -0.9]]) points.push(p.clone().add(new Vector3(dx, dy, 0)));
    points.push(layout.tall
      ? p.clone().add(new Vector3(LABEL_ROOM_TALL, 0, 0))
      : p.clone().add(new Vector3(0, LABEL_ROOM_WIDE[id], 0)));
    if (id === 'dpi') points.push(p.clone().addScaledVector(layout.outward, EYE_REACH)); // the observer eye
  }
  for (const [name, from, to] of spans) {
    for (let i = 0; i <= 12; i += 1) points.push(layout.curves[name].getPointAt(from + ((to - from) * i) / 12));
  }
  return points;
}

// Where to stand to see `points` from a direction (azimuth, elevation in
// radians): recentre and move back until the content fills the frame. Uses
// `camera` (fov, aspect) as scratch; returns { target, distance }.
export function framePoints(camera, points, azimuth, elevation) {
  const target = new Box3().setFromPoints(points).getCenter(new Vector3());
  const direction = new Vector3(Math.sin(azimuth), elevation, Math.cos(azimuth)).normalize();
  const right = new Vector3();
  const up = new Vector3();
  const projected = new Vector3();
  const tanHalf = Math.tan((camera.fov * Math.PI) / 360);
  let distance = 24;
  for (let i = 0; i < 6; i += 1) {
    camera.position.copy(target).addScaledVector(direction, distance);
    camera.lookAt(target);
    camera.updateMatrixWorld();
    camera.updateProjectionMatrix();
    const box = new Box3();
    for (const point of points) box.expandByPoint(projected.copy(point).project(camera));
    right.setFromMatrixColumn(camera.matrixWorld, 0);
    up.setFromMatrixColumn(camera.matrixWorld, 1);
    const halfHeight = distance * tanHalf;
    target.addScaledVector(right, ((box.min.x + box.max.x) / 2) * halfHeight * camera.aspect);
    target.addScaledVector(up, ((box.min.y + box.max.y) / 2) * halfHeight);
    distance *= Math.max((box.max.x - box.min.x) / 2 / 0.94, (box.max.y - box.min.y) / 2 / 0.9);
  }
  return { target, distance };
}
