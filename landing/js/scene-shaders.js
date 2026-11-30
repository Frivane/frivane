// Small shader materials of the diagram, written for this page: an energy
// shield drawn as a honeycomb with a bright rim and a moving scan line, a
// rim-lit glass shell, and a beam that fades along its length. Colors are
// "brighter than white" where they should glow (scene-bloom.js picks those up).
import { AdditiveBlending, Color, DoubleSide, MeshBasicMaterial, ShaderMaterial } from './scene-three.js';

const UV_VERTEX = /* glsl */ `
  varying vec2 vUv;
  varying vec3 vNormalV;
  varying vec3 vViewV;
  void main() {
    vUv = uv;
    vNormalV = normalize(normalMatrix * normal);
    vec4 mv = modelViewMatrix * vec4(position, 1.0);
    vViewV = normalize(-mv.xyz);
    gl_Position = projectionMatrix * mv;
  }
`;

// uv in [0,1]^2 on a disk; honeycomb lines, rim and a sweep from the centre out.
const SHIELD_FRAGMENT = /* glsl */ `
  uniform vec3 color;
  uniform float level;
  uniform float time;
  uniform float cells;
  varying vec2 vUv;
  float hexDistance(vec2 p) {
    p = abs(p);
    return max(dot(p, normalize(vec2(1.0, 1.7320508))), p.x);
  }
  void main() {
    vec2 p = (vUv - 0.5) * 2.0;
    float r = length(p);
    if (r > 1.0) discard;
    vec2 g = p * cells;
    vec2 s = vec2(1.0, 1.7320508);
    vec2 a = mod(g, s) - s * 0.5;
    vec2 b = mod(g - s * 0.5, s) - s * 0.5;
    vec2 cell = dot(a, a) < dot(b, b) ? a : b;
    float edge = 1.0 - smoothstep(0.02, 0.07, 0.5 - hexDistance(cell));
    float rim = smoothstep(0.8, 0.985, r) * (1.0 - smoothstep(0.985, 1.0, r));
    float sweep = exp(-pow((r - fract(time * 0.35)) * 7.0, 2.0));
    float body = 0.05 + edge * (0.3 + 0.7 * r * r) + sweep * (0.25 + edge);
    float glow = body * (0.35 + level) + rim * (1.2 + 2.0 * level);
    gl_FragColor = vec4(color * glow, 1.0);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

const SHELL_FRAGMENT = /* glsl */ `
  uniform vec3 color;
  uniform float level;
  uniform float power;
  varying vec3 vNormalV;
  varying vec3 vViewV;
  void main() {
    float rim = pow(1.0 - abs(dot(normalize(vNormalV), normalize(vViewV))), power);
    gl_FragColor = vec4(color * rim * level, 1.0);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

// A cone or cylinder whose v runs along its length: bright at v=1, gone at v=0.
const BEAM_FRAGMENT = /* glsl */ `
  uniform vec3 color;
  uniform float level;
  varying vec2 vUv;
  varying vec3 vNormalV;
  varying vec3 vViewV;
  void main() {
    float along = pow(vUv.y, 1.6);
    float side = pow(abs(dot(normalize(vNormalV), normalize(vViewV))), 1.5);
    gl_FragColor = vec4(color * along * side * level, 1.0);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

function additive(fragmentShader, uniforms) {
  return new ShaderMaterial({
    uniforms, vertexShader: UV_VERTEX, fragmentShader,
    transparent: true, depthWrite: false, blending: AdditiveBlending, side: DoubleSide,
  });
}

export function shieldMaterial(color, cells = 7) {
  return additive(SHIELD_FRAGMENT, {
    color: { value: new Color(color) }, level: { value: 0 }, time: { value: 0 }, cells: { value: cells },
  });
}

export function shellMaterial(color, level = 1, power = 2.5) {
  return additive(SHELL_FRAGMENT, { color: { value: new Color(color) }, level: { value: level }, power: { value: power } });
}

export function beamMaterial(color, level = 1) {
  return additive(BEAM_FRAGMENT, { color: { value: new Color(color) }, level: { value: level } });
}

// A plain unlit color, `strength` times brighter than its hex value.
export function lit(color, strength = 1, opacity = 1) {
  return new MeshBasicMaterial({
    color: new Color(color).multiplyScalar(strength), transparent: opacity < 1, opacity, depthWrite: opacity >= 1,
  });
}

// Recolor any of the materials above (or a lit() one) to `color` at `strength`.
export function setTone(material, color, strength = 1) {
  if (material.uniforms && material.uniforms.color) material.uniforms.color.value.set(color);
  else material.color.set(color).multiplyScalar(strength);
}
