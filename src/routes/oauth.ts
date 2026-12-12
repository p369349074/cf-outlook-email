import { Hono } from 'hono';
import { deleteCookie, getCookie, getSignedCookie, setSignedCookie } from 'hono/cookie';
import type { Env } from '../types';
import { authMiddleware } from '../auth';
import { first, run } from '../db';
import { MS_AUTHORITY, MS_SCOPE } from '../graph';
import { ok, badRequest } from '../response';

const DEFAULT_CLIENT_ID = '9e5f94bc-e8a4-4e73-b8be-63364c29d753';
const TOKEN_URL = 'https://login.microsoftonline.com/common/oauth2/v2.0/token';
const CALLBACK = '/api/oauth/callback';
const FLOW = 'ms_oauth';
const oauth = new Hono<{ Bindings: Env }>();
oauth.use('*', authMiddleware());

oauth.post('/authorize', async (c) => {
  if (!c.env.MS_CLIENT_ID || !c.env.MS_CLIENT_SECRET) return badRequest('未配置 Microsoft Web 应用');
  const origin = new URL(c.req.url).origin;
  if (c.req.header('Origin') !== origin) return badRequest('请求来源无效');
  const body = await c.req.json<{ id?: number; email?: string; group?: number }>();
  const id = body.id ?? 0;
  const group = body.group ?? 1;
  if (!Number.isSafeInteger(id) || id < 0 || !Number.isSafeInteger(group) || group < 1) {
    return badRequest('账号或分组无效');
  }
  const account = id ? await first<{ email: string }>(c.env.DB, 'SELECT email FROM accounts WHERE id = ?', [id]) : null;
  if (id && !account) return badRequest('账号不存在');
  const email = (account?.email || body.email || '').trim().toLowerCase();
  if (email && !/^[^\s@]{1,64}@[^\s@]{1,190}$/.test(email)) return badRequest('邮箱地址无效');

  const state = crypto.randomUUID();
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const flow = { state, verifier, id, email, group, expires: Date.now() + 600000 };
  await setSignedCookie(c, FLOW, JSON.stringify(flow), c.env.COOKIE_SECRET + ':' + getCookie(c, 'session'), {
    path: CALLBACK, maxAge: 600, httpOnly: true, secure: true, sameSite: 'Lax',
  });

  const params = new URLSearchParams({
    client_id: c.env.MS_CLIENT_ID, response_type: 'code', redirect_uri: origin + CALLBACK,
    scope: MS_SCOPE, state, code_challenge: challenge, code_challenge_method: 'S256',
  });
  if (email) params.set('login_hint', email);
  else params.set('prompt', 'select_account');
  c.header('Cache-Control', 'no-store');
  return c.json({ success: true, data: { url: MS_AUTHORITY + '/authorize?' + params } });
});

// POST /api/oauth/exchange - manual flow: exchange a code obtained via the
// https://localhost redirect (registered for the Thunderbird public client),
// so users can authorize WITHOUT registering their own Azure app.
oauth.post('/exchange', async (c) => {
  const body = (await c.req.json().catch(() => ({}))) as {
    code?: string;
    client_id?: string;
    redirect_uri?: string;
  };
  const code = body.code?.trim();
  if (!code) return badRequest('请提供授权码 code');

  const clientId = body.client_id?.trim() || DEFAULT_CLIENT_ID;
  const redirectUri = body.redirect_uri?.trim() || 'https://localhost';

  try {
    const tokenRes = await fetch(TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: clientId,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        scope: 'Mail.ReadWrite offline_access',
      }).toString(),
    });

    const data = (await tokenRes.json()) as Record<string, unknown>;
    if (!tokenRes.ok || !data.refresh_token) {
      const errMsg = (data.error_description as string) || (data.error as string) || 'Token exchange failed';
      return badRequest(`换取令牌失败: ${errMsg}`);
    }

    return ok({ client_id: clientId, refresh_token: data.refresh_token as string });
  } catch (e) {
    return badRequest(`网络错误: ${e instanceof Error ? e.message : 'unknown'}`);
  }
});

oauth.get('/callback', async (c) => {
  c.header('Cache-Control', 'no-store');
  c.header('Referrer-Policy', 'no-referrer');
  // Only fixed application messages go into the popup, never tokens or provider input.
  const finish = (error = '') => c.html(`<!doctype html><meta charset="utf-8">
    <title>Microsoft</title><p>${error || '授权成功，邮箱已保存。'}</p>
    <a href="/">返回</a>
    <script>
      history.replaceState(null, '', location.pathname);
      if (window.opener) {
        window.opener.postMessage({type:'oauth-callback', error:${JSON.stringify(error)}}, location.origin);
        window.close();
      }
    </script>`);

  const raw = await getSignedCookie(c, c.env.COOKIE_SECRET + ':' + getCookie(c, 'session'), FLOW);
  if (!raw) return finish('授权已失效，请重试');
  const flow = JSON.parse(raw);
  if (flow.expires < Date.now() || flow.state !== c.req.query('state')) return finish('授权校验失败，请重试');
  deleteCookie(c, FLOW, { path: CALLBACK, secure: true });
  const code = c.req.query('code');
  if (!code || c.req.query('error')) return finish('未完成 Microsoft 授权');
  const { MS_CLIENT_ID, MS_CLIENT_SECRET, DB } = c.env;
  if (!MS_CLIENT_ID || !MS_CLIENT_SECRET) return finish('未配置 Microsoft Web 应用');

  try {
    const response = await fetch(MS_AUTHORITY + '/token', {
      method: 'POST', redirect: 'error',
      body: new URLSearchParams({
        client_id: MS_CLIENT_ID, client_secret: MS_CLIENT_SECRET, grant_type: 'authorization_code',
        redirect_uri: new URL(c.req.url).origin + CALLBACK, code, code_verifier: flow.verifier, scope: MS_SCOPE,
      }),
    });
    const data = await response.json<{ access_token?: string; refresh_token?: string }>();
    if (!response.ok || !data.access_token || !data.refresh_token) return finish('换取令牌失败，请检查应用配置或重新授权');

    const profile = await fetch('https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName', {
      headers: { Authorization: 'Bearer ' + data.access_token }, redirect: 'error',
    });
    if (!profile.ok) return finish('无法核对 Microsoft 邮箱');
    const me = await profile.json<{ mail?: string; userPrincipalName?: string }>();
    const email = (me.mail || me.userPrincipalName || '').trim().toLowerCase();
    if (!email.includes('@') || (flow.email && flow.email !== email)) {
      return finish('登录邮箱不匹配，未修改账号');
    }
    const result = flow.id
      ? await run(DB, `UPDATE accounts SET client_id = ?, refresh_token = ?, status = 'active',
          updated_at = CURRENT_TIMESTAMP WHERE id = ? AND lower(email) = ?`,
          [MS_CLIENT_ID, data.refresh_token, flow.id, email])
      : await run(DB, `INSERT INTO accounts (email, client_id, refresh_token, group_id)
          SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM accounts WHERE lower(email) = ?)`,
          [email, MS_CLIENT_ID, data.refresh_token, flow.group, email]);
    if (!result.meta.changes) return finish(flow.id ? '账号已变更，请重试' : '邮箱已存在，请在编辑账号中重新授权');
    return finish();
  } catch {
    return finish('Microsoft 授权或保存失败，请稍后重试');
  }
});

export default oauth;
