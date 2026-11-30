// The planet behind the diagram: NASA imagery of the Earth by day (Blue
// Marble Next Generation) and at night (city lights), seen from orbit with
// its night side toward the viewer and the sunrise along the rim, under the
// NASA deep star map. The images are files next to the page
// (../assets/earth, provenance in ../assets/README.md); they are requested
// only after the scene is already drawing, and until they arrive (or if they
// never do) the planet is a dark sphere with its atmosphere.
import {
  AdditiveBlending, BackSide, Color, Group, Mesh, MeshBasicMaterial, SRGBColorSpace, ShaderMaterial, SphereGeometry,
  TextureLoader, Vector3,
} from './scene-three.js';

const RADIUS = 30;
const CENTER = [-3, -33, -50];
const SKY_RADIUS = 120;
const TURN = [-3.002, -1.026, 3.036];
// Where the sun is (world direction): behind the planet and up to the left,
// so the visible face is at night and the rim catches the sunrise.
const SUN = new Vector3(-0.32, 0.4, -0.86).normalize();
const FILES = {
  full: { day: 'earth-day-5400.webp', lights: 'earth-lights-5400.webp', stars: 'stars-4096.webp' },
  lite: { day: 'earth-day-2048.webp', lights: 'earth-lights-2048.webp', stars: 'stars-2048.webp' },
};

const SURFACE_VERTEX = /* glsl */ `
  varying vec2 vUv;
  varying vec3 vNormalW;
  varying vec3 vPosW;
  void main() {
    vUv = uv;
    vNormalW = normalize(mat3(modelMatrix) * normal);
    vec4 world = modelMatrix * vec4(position, 1.0);
    vPosW = world.xyz;
    gl_Position = projectionMatrix * viewMatrix * world;
  }
`;

const SURFACE_FRAGMENT = /* glsl */ `
  uniform sampler2D dayMap;
  uniform sampler2D lightsMap;
  uniform float hasMaps;
  uniform vec3 sunDir;
  uniform vec3 airColor;
  varying vec2 vUv;
  varying vec3 vNormalW;
  varying vec3 vPosW;
  void main() {
    vec3 n = normalize(vNormalW);
    vec3 v = normalize(cameraPosition - vPosW);
    vec3 day = mix(vec3(0.012, 0.022, 0.045), texture2D(dayMap, vUv).rgb, hasMaps);
    vec3 night = texture2D(lightsMap, vUv).rgb * hasMaps;
    float ndl = dot(n, sunDir);
    float lit = smoothstep(-0.12, 0.3, ndl);
    float ocean = smoothstep(0.02, 0.09, day.b - day.r) * (1.0 - smoothstep(0.08, 0.2, dot(day, vec3(0.333))));
    vec3 h = normalize(sunDir + v);
    float glint = pow(max(dot(n, h), 0.0), 70.0) * ocean * lit * 1.4;
    vec3 color = day * (max(ndl, 0.0) * 1.7 + 0.02) + vec3(1.0, 0.9, 0.75) * glint;
    float city = smoothstep(0.07, 0.45, dot(night, vec3(0.299, 0.587, 0.114)));
    color += night * vec3(1.0, 0.72, 0.42) * city * (1.0 - lit) * 1.35;
    float rim = pow(1.0 - max(dot(n, v), 0.0), 3.0);
    color += airColor * rim * (0.12 + 0.9 * smoothstep(-0.35, 0.45, ndl));
    gl_FragColor = vec4(color, 1.0);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

const AIR_VERTEX = /* glsl */ `
  varying vec3 vNormalV;
  varying vec3 vNormalW;
  void main() {
    vNormalV = normalize(normalMatrix * normal);
    vNormalW = normalize(mat3(modelMatrix) * normal);
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;

const AIR_FRAGMENT = /* glsl */ `
  uniform vec3 airColor;
  uniform vec3 sunDir;
  varying vec3 vNormalV;
  varying vec3 vNormalW;
  void main() {
    float edge = pow(clamp(0.72 + vNormalV.z, 0.0, 1.0), 5.0);
    float lit = 0.18 + smoothstep(-0.45, 0.55, dot(normalize(vNormalW), sunDir)) * 1.4;
    gl_FragColor = vec4(airColor * edge * lit, 1.0);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

function surface(uniforms) {
  const material = new ShaderMaterial({ uniforms, vertexShader: SURFACE_VERTEX, fragmentShader: SURFACE_FRAGMENT });
  const mesh = new Mesh(new SphereGeometry(RADIUS, 160, 96), material);
  // Turn Europe (about 46° N, 18° E) toward the middle of the wide shots, north up.
  mesh.rotation.set(...TURN);
  return mesh;
}

function atmosphere(uniforms) {
  const material = new ShaderMaterial({
    uniforms, vertexShader: AIR_VERTEX, fragmentShader: AIR_FRAGMENT,
    side: BackSide, blending: AdditiveBlending, transparent: true, depthWrite: false,
  });
  const mesh = new Mesh(new SphereGeometry(RADIUS * 1.045, 96, 64), material);
  return mesh;
}

function sky() {
  const material = new MeshBasicMaterial({ color: 0x9aa6bd, side: BackSide, depthWrite: false, fog: false });
  const mesh = new Mesh(new SphereGeometry(SKY_RADIUS, 48, 32), material);
  mesh.rotation.set(0.5, 1.1, 0.2);
  mesh.renderOrder = -1;
  return mesh;
}

function load(loader, name) {
  return new Promise((resolve, reject) => {
    loader.load(new URL(`../assets/earth/${name}`, import.meta.url).href, (texture) => {
      texture.colorSpace = SRGBColorSpace;
      texture.anisotropy = 4;
      resolve(texture);
    }, undefined, reject);
  });
}

// quality: 'full' or 'lite' (smaller images). onReady(true|false) after the
// images have arrived or failed; a visitor who asked to save data gets none.
export function createEarth(quality, onReady) {
  const group = new Group();
  const uniforms = {
    dayMap: { value: null }, lightsMap: { value: null }, hasMaps: { value: 0 },
    sunDir: { value: SUN.clone() }, airColor: { value: new Color(0.26, 0.55, 1.0) },
  };
  const planet = new Group();
  planet.position.set(...CENTER);
  const ground = surface(uniforms);
  planet.add(ground, atmosphere(uniforms));
  const stars = sky();
  stars.visible = false;
  group.add(stars, planet);
  const textures = [];
  let live = true;

  if (navigator.connection && navigator.connection.saveData) {
    queueMicrotask(() => onReady(false));
  } else {
    const loader = new TextureLoader();
    const files = FILES[quality] || FILES.full;
    Promise.all([load(loader, files.day), load(loader, files.lights), load(loader, files.stars)]).then(([day, lights, starMap]) => {
      textures.push(day, lights, starMap);
      if (!live) return textures.forEach((texture) => texture.dispose());
      uniforms.dayMap.value = day;
      uniforms.lightsMap.value = lights;
      uniforms.hasMaps.value = 1;
      stars.material.map = starMap;
      stars.material.needsUpdate = true;
      stars.visible = true;
      onReady(true);
      return undefined;
    }, () => onReady(false));
  }

  return {
    group,
    // A very slow turn of the planet; the stars stay.
    update(t) {
      ground.rotation.y = TURN[1] + t * 0.004;
    },
    dispose() {
      live = false;
      textures.forEach((texture) => texture.dispose());
      group.traverse((object) => {
        if (object.geometry) object.geometry.dispose();
        if (object.material) object.material.dispose();
      });
    },
  };
}
