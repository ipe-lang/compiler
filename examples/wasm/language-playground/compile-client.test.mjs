// Run: node --test compile-client.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';

import { createCompileClient } from './compile-client.mjs';

// Workers that answer only when the test tells them to.
function fakeWorkers() {
  const spawned = [];
  const spawn = () => {
    const worker = {
      posted: [],
      terminated: false,
      postMessage(message) {
        this.posted.push(message);
      },
      terminate() {
        this.terminated = true;
      },
    };
    spawned.push(worker);
    return worker;
  };
  return { spawned, client: createCompileClient(spawn) };
}

function compiled(id, emitted) {
  return { data: { id, ok: true, diagnostics: '', emitted_rust: emitted } };
}

test('a trap resolves, and the next request goes to a new worker', async () => {
  const { spawned, client } = fakeWorkers();
  const first = client.compile('deep');
  spawned[0].onmessage({ data: { id: spawned[0].posted[0].id, trapped: true } });
  assert.deepEqual(await first, { state: 'trapped' });
  assert.equal(spawned[0].terminated, true);

  const second = client.compile('shallow');
  assert.equal(spawned.length, 2);
  assert.equal(spawned[0].posted.length, 1);
  spawned[1].onmessage(compiled(spawned[1].posted[0].id, 'rust'));
  assert.equal((await second).emittedRust, 'rust');
});

test('a stale response is dropped', async () => {
  const { spawned, client } = fakeWorkers();
  const older = client.compile('a');
  const newer = client.compile('b');
  assert.deepEqual(await older, { state: 'superseded' });
  const [a, b] = spawned[0].posted;
  spawned[0].onmessage(compiled(a.id, 'rust of a'));
  spawned[0].onmessage(compiled(b.id, 'rust of b'));
  assert.equal((await newer).emittedRust, 'rust of b');
});

test('a trap on a superseded request resends the latest to a new worker', async () => {
  const { spawned, client } = fakeWorkers();
  client.compile('deep');
  const newer = client.compile('shallow');
  spawned[0].onmessage({ data: { id: spawned[0].posted[0].id, trapped: true } });
  assert.equal(spawned[0].terminated, true);
  assert.equal(spawned.length, 2);
  assert.equal(spawned[1].posted[0].source, 'shallow');
  spawned[1].onmessage(compiled(spawned[1].posted[0].id, 'rust'));
  assert.equal((await newer).state, 'done');
});

test('a worker error resolves as trapped and replaces the worker', async () => {
  const { spawned, client } = fakeWorkers();
  const first = client.compile('a');
  spawned[0].onerror();
  assert.deepEqual(await first, { state: 'trapped' });
  assert.equal(spawned[0].terminated, true);
  client.compile('b');
  assert.equal(spawned.length, 2);
});

test('a discarded worker answers nothing', async () => {
  const { spawned, client } = fakeWorkers();
  const first = client.compile('a');
  spawned[0].onerror();
  await first;
  const second = client.compile('b');
  const { id } = spawned[1].posted[0];
  spawned[0].onmessage(compiled(id, 'rust of the dead worker'));
  spawned[0].onerror();
  spawned[1].onmessage(compiled(id, 'rust of b'));
  assert.equal((await second).emittedRust, 'rust of b');
});

test('a compiler that does not load is failed, not trapped', async () => {
  const { spawned, client } = fakeWorkers();
  const first = client.compile('a');
  spawned[0].onmessage({ data: { id: spawned[0].posted[0].id, failed: 'no pkg' } });
  assert.deepEqual(await first, { state: 'failed', error: 'no pkg' });
});
