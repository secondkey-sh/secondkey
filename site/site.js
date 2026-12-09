for (const box of document.querySelectorAll('.code')) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.textContent = 'Copy';
  btn.addEventListener('click', async () => {
    const cmds = [...box.querySelectorAll('.cmd')].map(e => e.textContent);
    await navigator.clipboard.writeText(cmds.join('\n'));
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
  });
  box.appendChild(btn);
}
for (const b of document.querySelectorAll('[data-copy]')) {
  b.addEventListener('click', async () => {
    await navigator.clipboard.writeText(document.querySelector(b.dataset.copy).value);
    b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy'; }, 1500);
  });
}
document.getElementById('copy-full')?.addEventListener('click', async (ev) => {
  const md = await (await fetch('/agent.md')).text();
  await navigator.clipboard.writeText('Follow these instructions:\n\n' + md);
  ev.target.textContent = 'Copied the full instructions';
});
const links = [...document.querySelectorAll('nav.toc a')];
const spy = new IntersectionObserver(entries => {
  for (const e of entries) if (e.isIntersecting) {
    links.forEach(a => a.classList.toggle('active', a.getAttribute('href') === '#' + e.target.id));
  }
}, { rootMargin: '-80px 0px -70% 0px' });
document.querySelectorAll('main h2[id]').forEach(h => spy.observe(h));
