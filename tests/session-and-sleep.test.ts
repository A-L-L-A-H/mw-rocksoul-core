import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createCoreServer } from '../src/server.js';
import { PersistentSessionStore } from '../src/session-store.js';

describe('session resume, fork, and local-only routing', () => {
  let server: ReturnType<typeof Bun.serve>;
  let baseUrl: string;
  let directory: string;

  beforeAll(async () => {
    directory = await mkdtemp(path.join(os.tmpdir(), 'rocksoul-session-'));
    server = createCoreServer({
      port: 0,
      hostname: '127.0.0.1',
      sessionStore: new PersistentSessionStore(path.join(directory, 'sessions.json')),
    });
    baseUrl = `http://127.0.0.1:${server.port}`;
  });

  afterAll(async () => {
    server.stop(true);
    await rm(directory, { recursive: true, force: true });
  });

  test('supports resume and fork bridge contracts', async () => {
    const storePath = path.join(directory, 'sessions.json');
    const create = await fetch(`${baseUrl}/v1/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Original' }),
    });
    expect(create.status).toBe(201);
    const session = (await create.json()).session;
    const turn = await fetch(`${baseUrl}/v1/sessions/${session.id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ role: 'user', content: 'hello' }),
    });
    expect(turn.status).toBe(201);

    const resume = await fetch(`${baseUrl}/v1/sessions/${session.id}/resume`, { method: 'POST' });
    expect(await resume.json()).toMatchObject({ id: session.id, title: 'Original', mode: 'act', messageCount: 1 });
    const fork = await fetch(`${baseUrl}/v1/sessions/${session.id}/fork`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ newTitle: 'Branch' }),
    });
    expect(fork.status).toBe(201);
    expect((await fork.json()).session).toMatchObject({ title: 'Branch', parentSessionId: session.id });
    expect(storePath).not.toBe(path.join(process.cwd(), '.rocksoul', 'sessions.json'));
  });

  test('defaults router classification to local_only', async () => {
    const response = await fetch(`${baseUrl}/v1/router/select`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    expect(response.status).toBe(200);
    expect((await response.json()).isLocal).toBe(true);
  });
});
