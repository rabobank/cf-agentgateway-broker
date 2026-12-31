(() => {
  const get = id => document.getElementById(id);
  const key = get('identity'), file = get('file'), status = get('status');
  const unlock = get('unlock');
  let version = 0;
  function lock() {
    version++;
    key.value = file.value = get('payload').textContent = '';
    status.textContent = 'Locked';
  }
  get('clear').onclick = lock;
  window.addEventListener('pagehide', lock);
  unlock.onclick = async () => {
    const current = ++version;
    unlock.disabled = true;
    get('payload').textContent = '';
    status.textContent = 'Checking capture…';
    try {
      if (file.files.length) {
        if (key.value || file.files[0].size > 16384) {
          status.textContent = 'Use one small identity file or one pasted private key.';
          return;
        }
        const contents = await file.files[0].text();
        if (current !== version) return;
        key.value = contents.split(/\r?\n/).find(line => line.startsWith('AGE-SECRET-KEY-')) || '';
      }
      const go = new Go();
      const bytes = Uint8Array.from(atob(get('wasm').textContent), c => c.charCodeAt(0));
      const {instance} = await WebAssembly.instantiate(bytes, go.importObject);
      if (current !== version) return;
      await go.run(instance);
    } catch {
      if (current === version) status.textContent = 'Unable to open this capture. Use a browser with WebAssembly support.';
    } finally {
      file.value = key.value = '';
      unlock.disabled = false;
    }
  };
})();
