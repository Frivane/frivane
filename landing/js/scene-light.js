// Lights and reflections. The models are metal with lit strips, so besides
// two lamps the scene gets a small environment to reflect: a dark room with
// a few coloured light panels, drawn once in code (no image file).
import {
  BackSide, BoxGeometry, Color, DirectionalLight, HemisphereLight, Mesh, MeshBasicMaterial, PMREMGenerator, Scene,
} from './scene-three.js';

// [color, brightness, size x/y/z, position x/y/z]
const PANELS = [
  [0xdcefff, 9, [9, 0.2, 9], [0, 9, 2]],
  [0x54d6ff, 7, [0.2, 7, 9], [-10, 1, 3]],
  [0x7b6cff, 4, [0.2, 6, 8], [10, 0, -2]],
  [0xffffff, 5, [10, 5, 0.2], [2, 3, 10]],
  [0x2f7fd1, 3, [14, 0.2, 14], [0, -9, 0]],
];

function buildEnvironment(renderer) {
  const room = new Scene();
  const meshes = [new Mesh(new BoxGeometry(24, 24, 24), new MeshBasicMaterial({ color: 0x0b1524, side: BackSide }))];
  for (const [color, brightness, size, position] of PANELS) {
    const material = new MeshBasicMaterial({ color: new Color(color).multiplyScalar(brightness) });
    const panel = new Mesh(new BoxGeometry(...size), material);
    panel.position.set(...position);
    meshes.push(panel);
  }
  room.add(...meshes);
  const generator = new PMREMGenerator(renderer);
  const target = generator.fromScene(room, 0.04);
  generator.dispose();
  for (const mesh of meshes) {
    mesh.geometry.dispose();
    mesh.material.dispose();
  }
  return target;
}

// Returns a function that frees the environment texture.
export function lightScene(scene, renderer) {
  scene.add(new HemisphereLight(0xcfeaff, 0x0a1324, 1.1));
  const key = new DirectionalLight(0xffffff, 1.9);
  key.position.set(4, 9, 7);
  const rim = new DirectionalLight(0x54d6ff, 1.4);
  rim.position.set(-7, 2, -6);
  scene.add(key, rim);
  const environment = buildEnvironment(renderer);
  scene.environment = environment.texture;
  scene.environmentIntensity = 0.85;
  return () => {
    scene.environment = null;
    environment.dispose();
  };
}
