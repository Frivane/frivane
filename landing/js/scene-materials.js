// Shared colors and material helpers. No textures: every surface is a flat
// or emissive color, so the scene stays light on memory and bandwidth.
import { DoubleSide, LineBasicMaterial, LineDashedMaterial, MeshBasicMaterial, MeshStandardMaterial } from './scene-three.js';

export const PALETTE = {
  cyan: 0x54d6ff,
  cyanSoft: 0x9fe8ff,
  blue: 0x2f7fd1,
  violet: 0xb18cff,
  green: 0x5be3a1,
  amber: 0xffb547,
  red: 0xff5c5c,
  yellow: 0xffe066,
  white: 0xeef4ff,
  slate: 0x1d2c47,
  steel: 0x2a3b5c,
};

export function solid(color, roughness = 0.55) {
  return new MeshStandardMaterial({ color, roughness, metalness: 0.15 });
}

export function glow(color, intensity = 0.7, opacity = 1) {
  return new MeshStandardMaterial({
    color,
    emissive: color,
    emissiveIntensity: intensity,
    roughness: 0.4,
    metalness: 0.1,
    transparent: opacity < 1,
    opacity,
  });
}

export function ghost(color, opacity) {
  return new MeshBasicMaterial({ color, transparent: true, opacity, depthWrite: false, side: DoubleSide });
}

export function line(color, opacity = 1) {
  return new LineBasicMaterial({ color, transparent: opacity < 1, opacity });
}

export function dashed(color) {
  return new LineDashedMaterial({ color, dashSize: 0.22, gapSize: 0.16 });
}

// Free every geometry and material below an object (materials may be shared).
export function disposeTree(root) {
  const materials = new Set();
  root.traverse((object) => {
    if (object.geometry) object.geometry.dispose();
    const material = object.material;
    if (Array.isArray(material)) material.forEach((m) => materials.add(m));
    else if (material) materials.add(material);
  });
  materials.forEach((material) => material.dispose());
}
