import { afterEach, expect, it, vi } from 'vitest';
import oauth from '../src/routes/oauth';
import { issueSessionCookie } from '../src/auth';
import { getAccessToken } from '../src/graph';
import type { Env } from '../src/types';

const origin = 'https://mail.example';
const bind = vi.fn(() => ({
  first: async () => ({ email: 'me@example.com' }),
  run: async () => ({ meta: { changes: 1 } }),
}));
const env = {
  COOKIE_SECRET: 'test-cookie', MS_CLIENT_ID: 'web', MS_CLIENT_SECRET: 'test-secret',
  DB: { prepare: () => ({ bind }) },
} as unknown as Env;

afterEach(() => { vi.unstubAllGlobals(); vi.clearAllMocks(); });

async function begin(id = 5) {
  const session = 'session=' + await issueSessionCookie(env.COOKIE_SECRET);
  const start = await oauth.request(origin + '/authorize', {
    method: 'POST', headers: { cookie: session, origin }, body: JSON.stringify({ id }),
  }, env);
  const params = new URL((await start.json()).data.url).searchParams;
  expect(params.get('code_challenge_method')).toBe('S256');
  expect(params.get('client_id')).toBe('web');
  expect(params.has('client_secret')).toBe(false);
  const cookie = session + '; ' + start.headers.get('set-cookie')!.split(';')[0];
  return (state = params.get('state'), result = 'code=code') =>
    oauth.request(origin + '/callback?' + result + '&state=' + state, { headers: { cookie } }, env);
}

it('rejects altered state and cancelled consent without an exchange', async () => {
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);
  const callback = await begin();
  expect(await (await callback('wrong')).text()).toContain('校验失败');
  expect(await (await callback(undefined, 'error=access_denied')).text()).toContain('未完成');
  expect(fetch).not.toHaveBeenCalled();
});

it.each([0, 5])('saves verified credentials server side for account %i', async id => {
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json({ access_token: 'short', refresh_token: 'rotated' }))
    .mockResolvedValueOnce(Response.json({ mail: 'Me@example.com' }));
  vi.stubGlobal('fetch', fetch);
  const callback = await begin(id);
  const res = await callback();
  const html = await res.text();
  expect(html).toContain('授权成功');
  expect(html).not.toContain('rotated');
  expect(res.headers.get('set-cookie')).toContain('Max-Age=0');
  expect(fetch.mock.calls[0][1].body.get('client_secret')).toBe('test-secret');
  expect(bind).toHaveBeenLastCalledWith(...(id
    ? ['web', 'rotated', id, 'me@example.com']
    : ['me@example.com', 'web', 'rotated', 1, 'me@example.com']));
});

it('does not replace a different mailbox', async () => {
  vi.stubGlobal('fetch', vi.fn()
    .mockResolvedValueOnce(Response.json({ access_token: 'short', refresh_token: 'rotated' }))
    .mockResolvedValueOnce(Response.json({ mail: 'other@example.com' })));
  const callback = await begin();
  expect(await (await callback()).text()).toContain('不匹配');
  expect(bind).toHaveBeenCalledTimes(1);
});

it('uses the secret only for the registered Web app', async () => {
  const fetch = vi.fn(async () => Response.json({ access_token: 'short' }));
  vi.stubGlobal('fetch', fetch);
  await getAccessToken('web', 'old', env);
  await getAccessToken('legacy', 'old', env);
  const requests = fetch.mock.calls as unknown as [string, RequestInit][];
  expect(new URLSearchParams(String(requests[0][1].body)).get('client_secret')).toBe('test-secret');
  expect(new URLSearchParams(String(requests[1][1].body)).has('client_secret')).toBe(false);
});
