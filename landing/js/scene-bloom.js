// Glow around bright things (the paths, the halos, the city lights), written
// for this page with three.js core parts only: the scene is drawn into a
// floating-point image, its brightest parts are blurred through a short
// chain of smaller images and added back, then the result is tone mapped
// onto the canvas. `levels` sets the length of the chain (fewer on phones);
// with `enabled` false the scene is drawn straight to the canvas.
import {
  BufferGeometry, Float32BufferAttribute, HalfFloatType, LinearFilter, Mesh, NoBlending, OrthographicCamera,
  RGBAFormat, Scene, ShaderMaterial, Vector2, WebGLRenderTarget,
} from './scene-three.js';

const QUAD_VERTEX = /* glsl */ `
  varying vec2 vUv;
  void main() {
    vUv = position.xy * 0.5 + 0.5;
    gl_Position = vec4(position.xy, 0.0, 1.0);
  }
`;

// Bright pass + 5-tap blur on the way down (soft knee keeps edges gentle).
const DOWN_FRAGMENT = /* glsl */ `
  uniform sampler2D source;
  uniform vec2 texel;
  uniform float threshold;
  varying vec2 vUv;
  vec3 tap(vec2 uv) {
    vec3 c = texture2D(source, uv).rgb;
    if (threshold > 0.0) {
      float b = max(max(c.r, c.g), c.b);
      float soft = clamp(b - threshold + 0.25, 0.0, 0.5);
      soft = soft * soft * 2.0;
      c *= max(soft, b - threshold) / max(b, 1e-4);
    }
    return c;
  }
  void main() {
    vec3 sum = tap(vUv) * 4.0;
    sum += tap(vUv + texel * vec2(-1.0, -1.0));
    sum += tap(vUv + texel * vec2(1.0, -1.0));
    sum += tap(vUv + texel * vec2(-1.0, 1.0));
    sum += tap(vUv + texel * vec2(1.0, 1.0));
    gl_FragColor = vec4(sum / 8.0, 1.0);
  }
`;

// Tent filter on the way up, adding the smaller level onto the larger one.
const UP_FRAGMENT = /* glsl */ `
  uniform sampler2D source;
  uniform sampler2D base;
  uniform vec2 texel;
  varying vec2 vUv;
  void main() {
    vec3 sum = texture2D(source, vUv + texel * vec2(-1.0, 0.0)).rgb * 2.0;
    sum += texture2D(source, vUv + texel * vec2(1.0, 0.0)).rgb * 2.0;
    sum += texture2D(source, vUv + texel * vec2(0.0, -1.0)).rgb * 2.0;
    sum += texture2D(source, vUv + texel * vec2(0.0, 1.0)).rgb * 2.0;
    sum += texture2D(source, vUv + texel * vec2(-1.0, -1.0)).rgb;
    sum += texture2D(source, vUv + texel * vec2(1.0, -1.0)).rgb;
    sum += texture2D(source, vUv + texel * vec2(-1.0, 1.0)).rgb;
    sum += texture2D(source, vUv + texel * vec2(1.0, 1.0)).rgb;
    gl_FragColor = vec4(texture2D(base, vUv).rgb + sum / 12.0, 1.0);
  }
`;

const FINAL_FRAGMENT = /* glsl */ `
  uniform sampler2D scene;
  uniform sampler2D glow;
  uniform float strength;
  varying vec2 vUv;
  void main() {
    vec4 c = texture2D(scene, vUv);
    gl_FragColor = vec4(c.rgb + texture2D(glow, vUv).rgb * strength, 1.0);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

function target(width, height, samples = 0) {
  return new WebGLRenderTarget(Math.max(width, 1), Math.max(height, 1), {
    type: HalfFloatType, format: RGBAFormat, minFilter: LinearFilter, magFilter: LinearFilter, depthBuffer: false, samples,
  });
}

function pass(fragmentShader, uniforms, toneMapped = false) {
  return new ShaderMaterial({ vertexShader: QUAD_VERTEX, fragmentShader, uniforms, blending: NoBlending, depthTest: false, depthWrite: false, toneMapped });
}

export function createBloom(renderer, { levels = 5, strength = 0.85, threshold = 0.9, samples = 4 } = {}) {
  const geometry = new BufferGeometry();
  geometry.setAttribute('position', new Float32BufferAttribute([-1, -1, 0, 3, -1, 0, -1, 3, 0], 3));
  const quad = new Mesh(geometry);
  quad.frustumCulled = false;
  const quadScene = new Scene();
  quadScene.add(quad);
  const quadCamera = new OrthographicCamera(-1, 1, 1, -1, 0, 1);
  const down = pass(DOWN_FRAGMENT, { source: { value: null }, texel: { value: new Vector2() }, threshold: { value: 0 } });
  const up = pass(UP_FRAGMENT, { source: { value: null }, base: { value: null }, texel: { value: new Vector2() } });
  const final = pass(FINAL_FRAGMENT, { scene: { value: null }, glow: { value: null }, strength: { value: strength } }, true);
  let sceneTarget = null;
  let chain = [];
  let ups = []; // the way back up gets its own images (a pass may not read what it writes)
  let enabled = true;

  function draw(material, output) {
    quad.material = material;
    renderer.setRenderTarget(output);
    renderer.render(quadScene, quadCamera);
  }

  function setSize(width, height) {
    sceneTarget?.dispose();
    [...chain, ...ups].forEach((level) => level.dispose());
    const ratio = renderer.getPixelRatio();
    const w = Math.round(width * ratio);
    const h = Math.round(height * ratio);
    sceneTarget = new WebGLRenderTarget(Math.max(w, 1), Math.max(h, 1), { type: HalfFloatType, format: RGBAFormat, samples });
    chain = [];
    for (let i = 1; i <= levels; i += 1) chain.push(target(w >> i, h >> i));
    ups = chain.slice(0, -1).map((level) => target(level.width, level.height));
  }

  function render(scene, camera) {
    if (!enabled || !sceneTarget) {
      renderer.setRenderTarget(null);
      renderer.render(scene, camera);
      return;
    }
    renderer.setRenderTarget(sceneTarget);
    renderer.clear();
    renderer.render(scene, camera);
    let source = sceneTarget.texture;
    for (let i = 0; i < chain.length; i += 1) {
      down.uniforms.source.value = source;
      down.uniforms.texel.value.set(1 / chain[i].width, 1 / chain[i].height);
      down.uniforms.threshold.value = i === 0 ? threshold : 0;
      draw(down, chain[i]);
      source = chain[i].texture;
    }
    for (let i = chain.length - 1; i > 0; i -= 1) {
      const from = i === chain.length - 1 ? chain[i] : ups[i];
      up.uniforms.source.value = from.texture;
      up.uniforms.base.value = chain[i - 1].texture;
      up.uniforms.texel.value.set(1 / from.width, 1 / from.height);
      draw(up, ups[i - 1]);
    }
    final.uniforms.scene.value = sceneTarget.texture;
    final.uniforms.glow.value = (ups[0] || chain[0]).texture;
    draw(final, null);
  }

  return {
    setSize,
    render,
    setEnabled(value) {
      enabled = value;
    },
    get enabled() {
      return enabled;
    },
    dispose() {
      sceneTarget?.dispose();
      [...chain, ...ups].forEach((level) => level.dispose());
      [down, up, final].forEach((material) => material.dispose());
      geometry.dispose();
    },
  };
}
