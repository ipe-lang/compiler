// The UI thread's side of the compile worker.
//
// One worker serves the compiles. A worker that trapped is terminated and
// replaced, so no instance that trapped is asked again. Only the latest request
// is answered: every request resolves, as `done`, `trapped`, `failed` (the
// compiler does not load) or `superseded` by a newer one.

export function createCompileClient(spawnWorker) {
  let worker = null;
  let pending = null;
  let lastId = 0;

  function discard() {
    worker?.terminate();
    worker = null;
  }

  function settle(outcome) {
    const request = pending;
    pending = null;
    request?.resolve(outcome);
  }

  function send() {
    if (!worker) {
      const spawned = spawnWorker();
      // A discarded worker's late events answer nothing.
      spawned.onmessage = ({ data }) => {
        if (spawned === worker) receive(data);
      };
      spawned.onerror = () => {
        if (spawned !== worker) return;
        discard();
        settle({ state: 'trapped' });
      };
      worker = spawned;
    }
    worker.postMessage({ id: pending.id, source: pending.source });
  }

  function receive(data) {
    const latest = data.id === pending?.id;
    if (data.trapped) {
      discard();
      if (latest) settle({ state: 'trapped' });
      // An older request trapped with the latest one queued behind it.
      else if (pending) send();
      return;
    }
    if (!latest) return;
    if (data.failed !== undefined) {
      discard();
      settle({ state: 'failed', error: data.failed });
      return;
    }
    settle({
      state: 'done',
      ok: data.ok,
      diagnostics: data.diagnostics,
      emittedRust: data.emitted_rust,
    });
  }

  return {
    compile(source) {
      settle({ state: 'superseded' });
      lastId += 1;
      const id = lastId;
      return new Promise((resolve) => {
        pending = { id, source, resolve };
        send();
      });
    },
  };
}
