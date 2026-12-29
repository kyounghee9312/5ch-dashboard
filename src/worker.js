// 5채널 대시보드 서버: 상품 기록은 D1, 영상·사진 파일은 KV에 저장합니다.
const CHUNK = 10485760, DAY = 864e5, SESSION = 90 * DAY, KEEP = 7 * DAY;
const LIMIT = { video: { size: 104857600, count: 3 }, photo: { size: 20971520, count: 4 } };
const TOTAL = 950000000;
const TYPES = /^(video\/(mp4|quicktime|webm)|image\/(jpeg|png|webp|gif))$/;
const ID = /^[a-z0-9]{6,40}$/;

class Fail extends Error { constructor(status, code) { super(code); this.status = status; } }
const json = (data, status = 200, headers = {}) => Response.json(data, { status, headers: { 'Cache-Control': 'no-store', ...headers } });
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha = async text => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
const cookie = (value, age) => `__Host-s=${value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${age}`;
const setting = async (env, k) => (await env.DB.prepare('SELECT v FROM settings WHERE k=?').bind(k).first())?.v ?? null;
const putSetting = (env, k, v) => env.DB.prepare('INSERT INTO settings(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2').bind(k, v);
const token = req => (req.headers.get('Cookie') || '').match(/(?:^|; )__Host-s=([a-f0-9]{64})/)?.[1] || '';
const chunkKeys = m => Array.from({ length: m.chunks }, (_, n) => `${m.id}/${n}`);

async function authed(req, env) {
  const t = token(req);
  return !!t && !!(await env.DB.prepare('SELECT 1 FROM sessions WHERE id=? AND exp>?').bind(await sha(t), Date.now()).first());
}
async function openSession(env) {
  const t = hex(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE exp<?').bind(Date.now()),
    env.DB.prepare('INSERT INTO sessions(id,exp) VALUES(?,?)').bind(await sha(t), Date.now() + SESSION)
  ]);
  return json({ ok: true }, 200, { 'Set-Cookie': cookie(t, SESSION / 1000) });
}
// 비밀번호를 여러 번 틀리면 15분 동안 막습니다.
async function guard(req, env, check) {
  const ip = await sha('ip:' + (req.headers.get('CF-Connecting-IP') || '')), now = Date.now();
  const row = await env.DB.prepare('INSERT INTO attempts(ip,n,at) VALUES(?1,1,?2) ON CONFLICT(ip) DO UPDATE SET n=CASE WHEN at<?3 THEN 1 ELSE n+1 END, at=CASE WHEN at<?3 THEN ?2 ELSE at END RETURNING n').bind(ip, now, now - 9e5).first();
  if (row.n > 10) throw new Fail(429, 'locked');
  if (!await check()) throw new Fail(403, 'wrong');
  await env.DB.prepare('DELETE FROM attempts WHERE ip=? OR at<?').bind(ip, now - DAY).run();
}
async function removeMedia(env, rows) {
  if (!rows.length) return;
  await Promise.all(rows.flatMap(chunkKeys).map(k => env.FILES.delete(k)));
  await env.DB.prepare('DELETE FROM media WHERE id IN (SELECT value FROM json_each(?))').bind(JSON.stringify(rows.map(m => m.id))).run();
}
// 지운 지 7일 지난 상품의 파일과 하루 넘게 끝나지 않은 업로드를 정리합니다.
async function sweep(env, keep) {
  const now = Date.now();
  const { results } = await env.DB.prepare('SELECT m.id,m.chunks FROM media m LEFT JOIN items i ON i.id=m.item WHERE i.deleted<?1 OR (m.ready=0 AND m.at<?2) LIMIT 20').bind(now - keep, now - DAY).all();
  await removeMedia(env, results);
}
async function body(req, max) {
  const text = await req.text();
  if (text.length > max) throw new Fail(413, 'too_big');
  try { const v = JSON.parse(text); if (v && typeof v === 'object') return v; } catch {}
  throw new Fail(400, 'bad_json');
}

// 쿠팡 파트너스 API. 키는 Cloudflare Secret(COUPANG_ACCESS_KEY, COUPANG_SECRET_KEY)에서만 읽습니다.
const CP_HOST = 'https://api-gateway.coupang.com', CP_PATH = '/v2/providers/affiliate_open_api/apis/openapi/v1';
const CP_MAX = 15, FIND_MAX = 9, HOUR = 36e5;
const no = (status, error) => json({ ok: false, error }, status);
const minutes = ms => Math.max(1, Math.ceil(ms / 6e4));
const isPartner = u => u.hostname === 'coupa.ng' || (u.hostname === 'link.coupang.com' && !u.pathname.startsWith('/re/CSHARE'));
// 상품 주소는 상품 번호와 옵션만 남겨 보냅니다. 앱의 ‘공유하기’ 주소(/re/CSHARE…)는 수수료가 없는 주소라 상품 주소로 되돌립니다.
function productUrl(u) {
  const share = u.hostname === 'link.coupang.com';
  if (!share && !/^(www\.|m\.)?coupang\.com$/.test(u.hostname)) return '';
  const id = share ? u.searchParams.get('pageKey') : u.pathname.match(/\/products\/(\d+)/)?.[1];
  if (!/^\d+$/.test(id || '')) return share ? '' : u.href;
  const out = new URL('https://www.coupang.com/vp/products/' + id);
  for (const k of ['itemId', 'vendorItemId']) { const v = u.searchParams.get(k); if (/^\d+$/.test(v || '')) out.searchParams.set(k, v); }
  return out.href;
}
const coupangKeys = env => [env.COUPANG_ACCESS_KEY?.trim(), env.COUPANG_SECRET_KEY?.trim()];
const noKeys = () => no(503, '쿠팡 API 키가 아직 설정되지 않았어요. Cloudflare Secret에 등록해 주세요.');
async function coupangAuth(access, secret, message) {
  const date = new Date().toISOString().replace(/[-:]|\.\d+/g, '').slice(2), enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return `CEA algorithm=HmacSHA256, access-key=${access}, signed-date=${date}, signature=${hex(await crypto.subtle.sign('HMAC', key, enc.encode(date + message)))}`;
}
// 성공하면 { data }, 실패하면 { fail: 화면에 보여 줄 응답 }을 돌려줍니다.
async function coupang(env, method, path, query, send, notFound) {
  const [access, secret] = coupangKeys(env);
  let res, raw, d = null;
  try {
    res = await fetch(CP_HOST + CP_PATH + path + (query && '?' + query), {
      method, body: send && JSON.stringify(send), signal: AbortSignal.timeout(10000),
      headers: { 'Content-Type': 'application/json;charset=UTF-8', Authorization: await coupangAuth(access, secret, method + CP_PATH + path + query) }
    });
    raw = await res.text();
    try { d = JSON.parse(raw); } catch {}
  } catch { return { fail: no(502, '쿠팡에 연결하지 못했어요. 잠시 뒤 다시 해 주세요.') }; }
  const code = String(d?.rCode ?? ''), is = n => res.status === n || code === String(n);
  if (res.ok && code === '0') return { data: d.data };
  // 쿠팡이 돌려준 상태 코드와 메시지를 마지막 한 건만 남깁니다. 키는 지우고 적습니다.
  const why = JSON.stringify({ at: new Date().toISOString(), path, status: res.status, code: code.slice(0, 20), body: raw.replaceAll(access, '[key]').replaceAll(secret, '[key]').slice(0, 400) });
  await putSetting(env, 'coupang_error', why).run();
  if (is(429)) return { fail: no(429, '쿠팡 호출 한도를 넘었어요. 한 시간쯤 뒤에 다시 해 주세요.') };
  if (is(401)) return { fail: no(502, '쿠팡이 API 키를 받아 주지 않았어요. Cloudflare Secret에 넣은 키 두 개가 맞는지 확인해 주세요. (쿠팡 응답 401)') };
  if (is(403)) return { fail: no(502, '쿠팡이 요청을 막았어요. 잠시 뒤 다시 해 보고, 계속되면 쿠팡 파트너스의 API 이용 상태를 확인해 주세요. (쿠팡 응답 403)') };
  if (is(400) || res.ok) return { fail: no(400, notFound) };
  return { fail: no(502, '쿠팡 쪽에 문제가 있어요. 잠시 뒤 다시 해 주세요.') };
}
// 쿠팡 주소를 내 파트너스 링크로 바꿉니다.
async function deeplink(req, env) {
  const b = await body(req, 5000), wrong = '쿠팡이 이 주소를 바꾸지 못했어요. 상품 주소가 맞는지 확인해 주세요.';
  let u; try { u = new URL(String(b.url).trim()); } catch {}
  if (!u || !/^https?:$/.test(u.protocol) || u.username || u.port) return no(400, '주소 형식이 아니에요. 쿠팡 상품 주소 전체를 붙여 넣어 주세요.');
  if (isPartner(u)) return json({ ok: true, shortenUrl: u.href, alreadyConverted: true });
  const url = productUrl(u);
  if (!url) return no(400, '쿠팡 상품 주소가 아니에요. coupang.com 주소를 넣어 주세요.');
  if (coupangKeys(env).some(k => !k)) return noKeys();
  // 너무 자주 부르면 쿠팡이 이용을 막을 수 있어 한 시간에 15번까지만 부릅니다.
  const now = Date.now();
  const row = await env.DB.prepare("INSERT INTO attempts(ip,n,at) VALUES('coupang',1,?1) ON CONFLICT(ip) DO UPDATE SET n=CASE WHEN at<?2 THEN 1 ELSE n+1 END, at=CASE WHEN at<?2 THEN ?1 ELSE at END RETURNING n,at").bind(now, now - HOUR).first();
  if (row.n > CP_MAX) return no(429, `한 시간에 ${CP_MAX}번까지만 바꿀 수 있어요. ${minutes(row.at + HOUR - now)}분 뒤에 다시 해 주세요.`);
  const send = { coupangUrls: [url] };
  if (/^[\w-]{1,50}$/.test(b.subId || '')) send.subId = b.subId;
  const { data, fail } = await coupang(env, 'POST', '/deeplink', '', send, wrong), out = data?.[0]?.shortenUrl;
  if (fail) return fail;
  return /^https:\/\/(link\.coupang\.com|coupa\.ng)\//.test(out) ? json({ ok: true, shortenUrl: out }) : no(400, wrong);
}
// 검색어로 상품 후보를 찾습니다. 이미지는 쿠팡이 돌려준 주소만 씁니다.
async function search(req, env) {
  const word = String((await body(req, 2000)).keyword || '').replace(/\s+/g, ' ').trim().slice(0, 50), none = '맞는 상품을 찾지 못했어요. 검색어를 짧게 바꿔 보세요.';
  if (word.length < 2) return no(400, '상품명이나 검색어를 두 글자 이상 적어 주세요.');
  if (coupangKeys(env).some(k => !k)) return noKeys();
  // 검색은 쿠팡 제한이 더 빡빡해서, 최근 한 시간에 9번까지만 2초 이상 간격으로 부릅니다.
  const now = Date.now(), last = "FROM attempts WHERE ip LIKE 'find:%' AND at>?1";
  const ok = await env.DB.prepare(`INSERT INTO attempts(ip,n,at) SELECT 'find:'||?3,1,?3 WHERE (SELECT COUNT(*) ${last})<?4 AND NOT EXISTS(SELECT 1 FROM attempts WHERE ip LIKE 'find:%' AND at>?2) ON CONFLICT(ip) DO NOTHING RETURNING 1 a`).bind(now - HOUR, now - 2000, now, FIND_MAX).first();
  if (!ok) {
    const row = await env.DB.prepare(`SELECT COUNT(*) n,MIN(at) at ${last}`).bind(now - HOUR).first();
    return row.n < FIND_MAX ? no(429, '조금 빨라요. 2초 뒤에 다시 눌러 주세요.') : no(429, `한 시간에 ${FIND_MAX}번까지만 불러올 수 있어요. ${minutes(row.at + HOUR - now)}분 뒤에 다시 해 주세요.`);
  }
  const { data, fail } = await coupang(env, 'GET', '/products/search', `keyword=${encodeURIComponent(word)}&limit=10&imageSize=512x512`, undefined, none);
  if (fail) return fail;
  const image = v => { const t = String(v || '').replace(/^http:/, 'https:'); return /^https:\/\/([\w-]+\.)*(coupang|coupangcdn)\.com\//.test(t) ? t : ''; };
  const items = (Array.isArray(data?.productData) ? data.productData : []).filter(p => p?.productName).map(p => ({
    id: String(p.productId), name: String(p.productName), price: Math.round(p.productPrice) || 0, image: image(p.productImage),
    url: /^https:\/\/link\.coupang\.com\//.test(p.productUrl) ? p.productUrl : ''
  }));
  return items.length ? json({ ok: true, items }) : no(404, none);
}

async function api(req, env, ctx, path) {
  const m = req.method, route = m + ' ' + path;
  if (m !== 'GET' && req.headers.get('Origin') !== new URL(req.url).origin) throw new Fail(403, 'origin');

  if (route === 'GET /session') {
    const salt = await setting(env, 'salt');
    return json({ setup: !salt, auth: !!salt && await authed(req, env), salt });
  }
  if (route === 'POST /setup') {
    const b = await body(req, 2000);
    if (!/^[a-f0-9]{32}$/.test(b.salt) || !/^[a-f0-9]{64}$/.test(b.key)) throw new Fail(400, 'bad_input');
    if (await setting(env, 'salt')) throw new Fail(409, 'done');
    await guard(req, env, async () => { const h = await setting(env, 'setup'); return !!h && h === await sha(String(b.token)); });
    await env.DB.batch([putSetting(env, 'pass', await sha(b.key)), putSetting(env, 'salt', b.salt), env.DB.prepare("DELETE FROM settings WHERE k='setup'")]);
    return openSession(env);
  }
  if (route === 'POST /login') {
    const b = await body(req, 2000);
    await guard(req, env, async () => { const h = await setting(env, 'pass'); return !!h && h === await sha(String(b.key)); });
    return openSession(env);
  }
  if (!await authed(req, env)) throw new Fail(401, 'login');

  if (route === 'POST /logout') {
    await env.DB.prepare('DELETE FROM sessions WHERE id=?').bind(await sha(token(req))).run();
    return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });
  }
  if (route === 'POST /coupang/deeplink') return deeplink(req, env);
  if (route === 'POST /coupang/search') return search(req, env);
  if (route === 'GET /state') {
    const [items, media, set] = await env.DB.batch([
      env.DB.prepare('SELECT data FROM items WHERE deleted IS NULL'),
      env.DB.prepare('SELECT id,item,kind,name,type,size,chunks,w,h,dur,thumb,at FROM media WHERE ready=1 ORDER BY at'),
      env.DB.prepare("SELECT k,v FROM settings WHERE k IN ('init','guide')")
    ]);
    const s = Object.fromEntries(set.results.map(r => [r.k, r.v]));
    ctx.waitUntil(sweep(env, KEEP).catch(() => {}));
    return json({ init: !!s.init, guide: s.guide ? JSON.parse(s.guide) : null, items: items.results.map(r => JSON.parse(r.data)), media: media.results });
  }
  if (route === 'POST /sync') {
    const b = await body(req, 1500000), now = Date.now(), up = b.up || [], del = b.del || [];
    if (!Array.isArray(up) || !Array.isArray(del) || up.some(x => !ID.test(x?.id)) || del.some(x => !ID.test(x))) throw new Fail(400, 'bad_input');
    const run = [putSetting(env, 'init', '1')];
    if (up.length) run.push(env.DB.prepare("INSERT INTO items(id,data,updated,deleted) SELECT json_extract(value,'$.id'),value,?2,NULL FROM json_each(?1) WHERE true ON CONFLICT(id) DO UPDATE SET data=excluded.data,updated=excluded.updated,deleted=NULL").bind(JSON.stringify(up), now));
    if (del.length) run.push(env.DB.prepare('UPDATE items SET deleted=?2 WHERE deleted IS NULL AND id IN (SELECT value FROM json_each(?1))').bind(JSON.stringify(del), now));
    if (b.guide && typeof b.guide === 'object') run.push(putSetting(env, 'guide', JSON.stringify(b.guide)));
    await env.DB.batch(run);
    return json({ ok: true });
  }
  if (route === 'POST /media') {
    const b = await body(req, 200000), lim = Object.hasOwn(LIMIT, b.kind) && LIMIT[b.kind];
    if (!lim || !ID.test(b.id) || !ID.test(b.item) || !TYPES.test(b.type) || b.type.startsWith('video') !== (b.kind === 'video') || !Number.isInteger(b.size) || b.size < 1) throw new Fail(400, 'bad_input');
    if (b.size > lim.size) throw new Fail(413, 'too_big');
    const thumb = /^data:image\/jpeg;base64,[A-Za-z0-9+/=]*$/.test(b.thumb) ? b.thumb : '', num = v => Number.isFinite(v) && v > 0 ? v : 0;
    const count = await env.DB.prepare('SELECT COUNT(*) n FROM media WHERE item=? AND kind=? AND ready=1').bind(b.item, b.kind).first();
    if (count.n >= lim.count) throw new Fail(409, 'full');
    const used = async () => (await env.DB.prepare('SELECT COALESCE(SUM(size),0) n FROM media').first()).n;
    if (await used() + b.size > TOTAL) { await sweep(env, 0); if (await used() + b.size > TOTAL) throw new Fail(507, 'storage'); }
    await env.DB.prepare('INSERT INTO media(id,item,kind,name,type,size,chunks,got,ready,w,h,dur,thumb,at) VALUES(?,?,?,?,?,?,?,0,0,?,?,?,?,?)')
      .bind(b.id, b.item, b.kind, String(b.name).slice(0, 200), b.type, b.size, Math.ceil(b.size / CHUNK), num(b.w), num(b.h), num(b.dur), thumb, Date.now()).run();
    return json({ chunk: CHUNK });
  }
  const p = path.match(/^\/media\/([a-z0-9]{6,40})(?:\/(\d{1,2}|done))?$/);
  if (p) {
    const row = await env.DB.prepare('SELECT id,type,size,chunks,got,ready FROM media WHERE id=?').bind(p[1]).first();
    if (!row) throw new Fail(404, 'none');
    if (m === 'DELETE' && !p[2]) { await removeMedia(env, [row]); return json({ ok: true }); }
    if (m === 'POST' && p[2] === 'done') {
      if (row.got !== row.chunks) throw new Fail(409, 'missing');
      await env.DB.prepare('UPDATE media SET ready=1 WHERE id=?').bind(row.id).run();
      return json({ ok: true });
    }
    const n = /^\d+$/.test(p[2]) ? +p[2] : -1;
    if (n < 0 || n >= row.chunks) throw new Fail(404, 'none');
    if (m === 'PUT') {
      const want = n === row.chunks - 1 ? row.size - n * CHUNK : CHUNK;
      if (row.ready || n > row.got || +req.headers.get('Content-Length') !== want) throw new Fail(400, 'bad_chunk');
      await env.FILES.put(`${row.id}/${n}`, req.body);
      await env.DB.prepare('UPDATE media SET got=MAX(got,?) WHERE id=?').bind(n + 1, row.id).run();
      return json({ ok: true });
    }
    if (m === 'GET') {
      const file = await env.FILES.get(`${row.id}/${n}`, 'stream');
      if (!file) throw new Fail(404, 'not_yet');
      return new Response(file, { headers: { 'Content-Type': 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' } });
    }
  }
  throw new Fail(404, 'none');
}

export default {
  async fetch(req, env, ctx) {
    const path = new URL(req.url).pathname;
    if (!path.startsWith('/api/')) return new Response('찾는 화면이 없어요.', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    try { return await api(req, env, ctx, path.slice(4)); }
    catch (e) {
      if (e instanceof Fail) return json({ error: e.message }, e.status);
      console.error(e.stack || String(e));
      return json({ error: 'server' }, 500);
    }
  }
};
