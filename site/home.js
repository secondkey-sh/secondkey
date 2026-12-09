// The start page: copy buttons, and the scene played one step at a time while it is on screen.
for (const b of document.querySelectorAll('[data-copy-text]')) {
  b.addEventListener('click', async () => {
    await navigator.clipboard.writeText(document.querySelector(b.dataset.copyText).textContent);
    b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy'; }, 1500);
  });
}
document.getElementById('copy-full')?.addEventListener('click', async ev => {
  const md = await (await fetch('/agent.md')).text();
  await navigator.clipboard.writeText('Follow these instructions:\n\n' + md);
  ev.target.textContent = 'Copied the full instructions for your agent';
});

const scene = document.getElementById('scene');
const stage = document.getElementById('stage');
// The scene is drawn at a fixed size. Shrink it to the width there is; the phone drawing may also
// grow a little, for a narrow window that is wider than a phone.
if (scene && stage) {
  const fit = () => {
    const narrow = stage.offsetWidth < 500;
    const k = Math.min(narrow ? 1.35 : 1.03, scene.clientWidth / stage.offsetWidth);
    stage.style.transform = k !== 1 ? `scale(${k})` : '';
    stage.style.marginBottom = k !== 1 ? `${stage.offsetHeight * (k - 1)}px` : '';
    stage.style.marginLeft = k > 1 ? `${(scene.clientWidth - stage.offsetWidth * k) / 2}px` : '';
  };
  new ResizeObserver(fit).observe(scene);
  fit();
}

if (scene) {
  // How long each step holds: asks, you approve, the chip unlocks, the agent works, locked again.
  const hold = [2600, 2800, 2400, 4200, 2600];
  const state = document.getElementById('gate-state');
  const buttons = [...scene.querySelectorAll('.steps [data-go]')];
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let step = 0, timer = null, tick = null, left = 1800;
  const clock = () => `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
  // The second word of a state is left out where the gate is small (see .gate em::after).
  const gate = (how, text, more = '') => { scene.dataset.gate = how; state.textContent = text; state.dataset.more = more; };
  const show = n => {
    step = n;
    scene.dataset.step = String(n);
    for (const b of buttons) { if (Number(b.dataset.go) === n) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current'); }
    clearInterval(tick); tick = null;
    if (n === 0) gate('locked', 'locked');
    if (n === 1) gate('waiting', 'waiting', ' for you');
    if (n === 2) { left = 1800; gate('open', clock(), ' left'); }
    if (n === 3) {
      // The time you chose runs down in front of you.
      if (scene.dataset.gate !== 'open') left = 1800;
      gate('open', clock(), ' left');
      if (!still) tick = setInterval(() => { left -= 1; state.textContent = clock(); }, 1000);
    }
    if (n === 4) {
      // Half an hour in a second: the rest of the time runs out, and the key locks by itself.
      if (still || scene.dataset.gate !== 'open') { gate('locked', 'locked'); return; }
      const from = left, start = performance.now();
      tick = setInterval(() => {
        const p = Math.min(1, (performance.now() - start) / 1100);
        left = Math.round(from * (1 - p) * (1 - p));
        state.textContent = clock();
        if (p === 1) { clearInterval(tick); tick = null; gate('locked', 'locked'); }
      }, 40);
    }
  };
  // You can approve in two places, so each round is answered from the other one: the iPhone, then a Mac.
  const next = () => {
    const n = (step + 1) % hold.length;
    if (n === 0) scene.dataset.by = scene.dataset.by === 'phone' ? 'mac' : 'phone';
    show(n); timer = setTimeout(next, hold[step]);
  };
  const stop = () => { clearTimeout(timer); timer = null; };
  let held = false;
  for (const b of buttons) b.addEventListener('click', () => {
    const n = Number(b.dataset.go);
    // A second click on the step it is held at lets it play on.
    if (held && n === step) { held = false; timer = setTimeout(next, 400); return; }
    held = true; stop(); show(n);
  });
  if (still) show(3);
  else {
    show(0);
    new IntersectionObserver(([e]) => {
      if (e.isIntersecting) { if (timer === null && !held) timer = setTimeout(next, hold[step]); } else stop();
    }).observe(scene);
  }
}
