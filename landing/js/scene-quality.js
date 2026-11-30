// How much the diagram draws on this device. Phones and small or coarse-
// pointer screens get the smaller Earth images, a shorter glow chain and no
// multisampling; everything else gets the full set. While the scene runs, a
// governor watches the frame rate and, if it stays low, first lowers the
// pixel density and then turns the glow off, so the page stays smooth.

const TARGET_FPS = 50;
const WINDOW_SECONDS = 2.5;

export function pickQuality() {
  const coarse = window.matchMedia && window.matchMedia('(pointer: coarse)').matches;
  const small = Math.min(window.screen.width, window.screen.height) < 720;
  const cores = navigator.hardwareConcurrency || 4;
  const lite = coarse || small || cores <= 4;
  return lite
    ? { textures: 'lite', maxRatio: 1.5, power: 'low-power', bloom: { levels: 4, strength: 0.55, threshold: 1.05, samples: 0 } }
    : { textures: 'full', maxRatio: 2, power: 'high-performance', bloom: { levels: 5, strength: 0.6, threshold: 1.05, samples: 4 } };
}

export function createGovernor(renderer, bloom, relayout) {
  let time = 0;
  let frames = 0;
  let stage = 0;
  return {
    get stage() {
      return stage;
    },
    // dt: seconds of one drawn frame while the scene is moving.
    sample(dt) {
      if (stage >= 2) return;
      time += dt;
      frames += 1;
      if (time < WINDOW_SECONDS) return;
      const fps = frames / time;
      time = 0;
      frames = 0;
      if (fps >= TARGET_FPS) return;
      stage += 1;
      if (stage === 1 && renderer.getPixelRatio() > 1) {
        renderer.setPixelRatio(1);
        relayout();
      } else {
        stage = 2;
        bloom.setEnabled(false);
      }
    },
  };
}
