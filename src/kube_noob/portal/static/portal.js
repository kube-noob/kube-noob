// Conveniences only: every page works without this file.
document.addEventListener('submit', (e) => {
  const form = e.target;
  const text = form.dataset && form.dataset.wait;
  const button = form.querySelector('button.go');
  if (!text || !button) return;
  button.disabled = true;
  button.textContent = text + '…';
  const said = document.createElement('p');
  said.setAttribute('role', 'status');
  said.className = 'quiet';
  said.textContent = 'This takes some seconds.';
  button.after(said);
});
addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });
document.querySelectorAll('pre > code').forEach((code) => {
  if (!navigator.clipboard) return;
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'copy';
  b.textContent = 'Copy';
  b.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(code.textContent); b.textContent = 'Copied'; } catch { b.textContent = 'Select it and copy'; }
    setTimeout(() => { b.textContent = 'Copy'; }, 2000);
  });
  code.parentElement.append(b);
});
document.querySelectorAll('.drop').forEach((box) => {
  const input = box.querySelector('input[type=file]');
  const over = (on) => (e) => { e.preventDefault(); box.classList.toggle('over', on); };
  box.addEventListener('dragover', over(true));
  box.addEventListener('dragleave', over(false));
  box.addEventListener('drop', (e) => { over(false)(e); if (e.dataTransfer.files.length) input.files = e.dataTransfer.files; });
});
