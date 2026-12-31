// The in-browser compiler, off the UI thread. Answers `{ id, source }` with
// `{ id, ok, diagnostics, emitted_rust }`, `{ id, failed }` when the compiler
// does not load, or `{ id, trapped: true }` when the compile throws. A trap
// leaves the wasm instance in an undefined state, so the worker then closes and
// is never asked again.

// Imported dynamically, so a bundle that does not load is answered as such.
const loaded = import('./pkg/ipe_wasm.js').then(async (bundle) => {
  await bundle.default();
  return bundle.compile;
});
// Each request awaits `loaded` and reports its rejection.
loaded.catch(() => {});

self.onmessage = async ({ data: { id, source } }) => {
  let compile;
  try {
    compile = await loaded;
  } catch (e) {
    self.postMessage({ id, failed: String(e) });
    return;
  }
  try {
    self.postMessage({ id, ...compile(source) });
  } catch (e) {
    self.postMessage({ id, trapped: true });
    self.close();
  }
};
