// Background depth: a field of soft stars and drifting dust on one canvas,
// drawn at up to 30 frames per second. With motion off it draws one still frame.
const COUNT = 220;
let canvas;
let ctx;
let stars = [];
let width = 0;
let height = 0;
let frame = 0;
let last = 0;
let running = false;
let shards = null;

// Faint glass shards near the edges give the background its depth; they are
// drawn once per size into an offscreen canvas.
function drawShards(ratio) {
  shards = document.createElement('canvas');
  shards.width = canvas.width;
  shards.height = canvas.height;
  const g = shards.getContext('2d');
  g.setTransform(ratio, 0, 0, ratio, 0, 0);
  let s = 11;
  const rand = () => ((s = (s * 16807) % 2147483647) / 2147483647);
  for (let i = 0; i < 46; i++) {
    const side = rand();
    const cx = side < 0.4 ? rand() * width * 0.3 : side < 0.8 ? width * (0.7 + rand() * 0.3) : rand() * width;
    const cy = rand() * height;
    const size = 60 + rand() * 200;
    const pts = [0, 1, 2].map(() => [cx + (rand() - 0.5) * size, cy + (rand() - 0.5) * size]);
    const grad = g.createLinearGradient(pts[0][0], pts[0][1], pts[2][0], pts[2][1]);
    grad.addColorStop(0, 'rgba(70, 140, 230, 0.06)');
    grad.addColorStop(1, 'rgba(70, 140, 230, 0)');
    g.beginPath();
    g.moveTo(pts[0][0], pts[0][1]);
    g.lineTo(pts[1][0], pts[1][1]);
    g.lineTo(pts[2][0], pts[2][1]);
    g.closePath();
    g.fillStyle = grad;
    g.fill();
    g.strokeStyle = `rgba(130, 195, 255, ${0.04 + rand() * 0.07})`;
    g.lineWidth = 0.8;
    g.stroke();
  }
}

function seed() {
  stars = Array.from({ length: COUNT }, () => ({
    x: Math.random(), y: Math.random(),
    r: Math.random() < 0.12 ? 1.1 + Math.random() * 1.1 : 0.35 + Math.random() * 0.7,
    a: 0.25 + Math.random() * 0.6,
    tw: Math.random() * Math.PI * 2,
    sp: 0.2 + Math.random() * 0.8,
    hue: Math.random() < 0.7 ? '170, 220, 255' : '190, 170, 255',
  }));
}

function resize() {
  const ratio = Math.min(window.devicePixelRatio || 1, 1.5);
  width = window.innerWidth;
  height = window.innerHeight;
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  drawShards(ratio);
  draw(0);
}

function draw(time) {
  ctx.clearRect(0, 0, width, height);
  if (shards && shards.width && shards.height) ctx.drawImage(shards, 0, 0, width, height);
  for (const star of stars) {
    const twinkle = 0.65 + 0.35 * Math.sin(star.tw + time * 0.0012 * star.sp);
    const x = ((star.x + time * 0.000004 * star.sp) % 1) * width;
    const y = star.y * height;
    ctx.globalAlpha = star.a * twinkle;
    ctx.fillStyle = `rgb(${star.hue})`;
    ctx.beginPath();
    ctx.arc(x, y, star.r, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.globalAlpha = 1;
}

function loop(now) {
  if (now - last > 32) {
    last = now;
    draw(now);
  }
  frame = requestAnimationFrame(loop);
}

export function setSkyRunning(on) {
  if (!ctx || on === running) return;
  running = on;
  cancelAnimationFrame(frame);
  if (on) frame = requestAnimationFrame(loop);
}

export function initSky(element) {
  canvas = element;
  ctx = canvas.getContext('2d');
  if (!ctx) return;
  seed();
  resize();
  window.addEventListener('resize', resize);
}
