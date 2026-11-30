// Packet shapes by name. make(name) returns a new object for one pool slot;
// geometry and materials are shared between the copies.
import { BoxGeometry, CapsuleGeometry, Mesh, OctahedronGeometry, SphereGeometry, TetrahedronGeometry } from './scene-three.js';
import { PALETTE } from './scene-materials.js';
import { lit } from './scene-shaders.js';

export const STYLE_NAMES = ['app', 'https', 'quic', 'geneva', 'decoy', 'dns', 'probe', 'page', 'core'];

// Small glowing shapes, brighter than white so that they bloom.
export function shapeStyles() {
  const table = {
    app: [new SphereGeometry(0.06, 12, 8), lit(PALETTE.white, 2.4)],
    https: [new CapsuleGeometry(0.075, 0.2, 6, 12).rotateZ(Math.PI / 2), lit(PALETTE.cyan, 2.6)],
    quic: [new SphereGeometry(0.12, 16, 12), lit(PALETTE.cyanSoft, 2.6)],
    geneva: [new BoxGeometry(0.13, 0.13, 0.13), lit(PALETTE.green, 2.6)],
    decoy: [new TetrahedronGeometry(0.17), lit(PALETTE.amber, 2.8)],
    dns: [new OctahedronGeometry(0.13), lit(PALETTE.yellow, 2.6)],
    probe: [new SphereGeometry(0.14, 16, 12), lit(0xff7a59, 3.0)],
    page: [new BoxGeometry(0.38, 0.48, 0.02), lit(0xcfe4ff, 0.75, 0.6)],
    core: [new SphereGeometry(0.065, 12, 10), lit(PALETTE.white, 3.5)],
  };
  return {
    make: (name) => new Mesh(table[name][0], table[name][1]),
    dispose() {
      for (const [geometry, material] of Object.values(table)) {
        geometry.dispose();
        material.dispose();
      }
    },
  };
}

// Make one object translucent (its sealed core then shows through). The
// copies of the materials are kept in `cache`, keyed by the original.
export function seeThrough(object, cache) {
  object.traverse((child) => {
    if (!child.material) return;
    let clear = cache.get(child.material);
    if (!clear) {
      clear = child.material.clone();
      clear.transparent = true;
      clear.opacity = 0.32;
      clear.depthWrite = false;
      cache.set(child.material, clear);
    }
    child.material = clear;
  });
}
