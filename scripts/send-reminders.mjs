/*
 * 우리 가족 달력 — reminder sender.
 * GitHub Actions runs this every 5 minutes. It reads the family plan from Firebase,
 * finds the reminders each device set for itself (/push/rem/<device>/<event>), and sends a
 * Web Push notification to that device only when one is due. No packages needed: Node's own crypto
 * does the Web Push encryption (RFC 8291) and the VAPID signature (RFC 8292).
 * The private key comes from the repository secret VAPID_PRIVATE_KEY.
 */
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const DB_URL = 'https://sohnpark-cde70-default-rtdb.firebaseio.com';
export const SITE_URL = 'https://sohnpark1205-oss.github.io/trip/';
export const VAPID_PUBLIC = 'BAfoOrRFeGLTQw3h-tgfGtfaD-6qX8Yel3moSIZDs5jsRpAs11i-nr_iN2R9IEF8VqL0avu_o_cpk7CvG61qLAk';
const WINDOW_MS = 60 * 60 * 1000;   /* send a reminder up to an hour late if a run was delayed */
const KEEP_SENT_MS = 3 * 24 * 3600 * 1000;
const REMIND = { '0': 0, '10': 10, '30': 30, '60': 60, '1440': 1440 };
const WD = '일월화수목금토';

/* ---------- base64url ---------- */
export const b64u = buf => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const unb64u = s => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');

/* ---------- Web Push encryption, RFC 8291 (aes128gcm) ---------- */
const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
export function encrypt(plaintext, p256dh, auth, opts = {}) {
  const uaPublic = unb64u(p256dh), authSecret = unb64u(auth);
  const ecdh = crypto.createECDH('prime256v1');
  if (opts.asPrivate) ecdh.setPrivateKey(unb64u(opts.asPrivate)); else ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey();
  const salt = opts.salt ? unb64u(opts.salt) : crypto.randomBytes(16);
  const secret = ecdh.computeSecret(uaPublic);
  const prkKey = hmac(authSecret, secret);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), uaPublic, asPublic, Buffer.from([1])]);
  const ikm = hmac(prkKey, keyInfo);
  const prk = hmac(salt, ikm);
  const cek = hmac(prk, Buffer.from('Content-Encoding: aes128gcm\0\x01')).subarray(0, 16);
  const nonce = hmac(prk, Buffer.from('Content-Encoding: nonce\0\x01')).subarray(0, 12);
  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const body = Buffer.concat([cipher.update(Buffer.concat([Buffer.from(plaintext), Buffer.from([2])])), cipher.final(), cipher.getAuthTag()]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([asPublic.length]), asPublic, body]);
}

/* ---------- VAPID, RFC 8292 ---------- */
export function vapidAuth(endpoint, privateKey, publicKey = VAPID_PUBLIC, nowSec = Math.floor(Date.now() / 1000)) {
  const pub = unb64u(publicKey);
  const key = crypto.createPrivateKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', d: privateKey, x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33, 65)) } });
  const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const claims = b64u(JSON.stringify({ aud: new URL(endpoint).origin, exp: nowSec + 12 * 3600, sub: SITE_URL }));
  const sig = crypto.sign('sha256', Buffer.from(head + '.' + claims), { key, dsaEncoding: 'ieee-p1363' });
  return 'vapid t=' + head + '.' + claims + '.' + b64u(sig) + ', k=' + publicKey;
}

/* ---------- dates in Korea time ---------- */
const pad = n => String(n).padStart(2, '0');
export function kstDate(ms) { const d = new Date(ms + 9 * 3600e3); return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()); }
function addDays(d, n) { const t = new Date(d + 'T00:00:00Z'); t.setUTCDate(t.getUTCDate() + n); return t.toISOString().slice(0, 10); }
function dayDiff(a, b) { return Math.round((Date.parse(b + 'T00:00:00Z') - Date.parse(a + 'T00:00:00Z')) / 864e5); }
function fmtTime(t) { const m = /^(\d{1,2}):(\d{2})$/.exec(t || ''); if (!m) return ''; const h = +m[1]; return (h < 12 ? '오전 ' : '오후 ') + (h % 12 === 0 ? 12 : h % 12) + ':' + m[2]; }
function fmtK(d) { const t = new Date(d + 'T00:00:00Z'); return (t.getUTCMonth() + 1) + '월 ' + t.getUTCDate() + '일 (' + WD[t.getUTCDay()] + ')'; }

/* ---------- same repeat rules as the page ---------- */
const lunarFmt = new Intl.DateTimeFormat('ko-KR-u-ca-dangi', { month: 'numeric', day: 'numeric', timeZone: 'UTC' });
const lunarCache = {};
export function lunarMD(d) {
  if (lunarCache[d] !== undefined) return lunarCache[d];
  const parts = lunarFmt.formatToParts(new Date(d + 'T12:00:00Z'));
  const m = (parts.find(x => x.type === 'month') || {}).value || '', dd = (parts.find(x => x.type === 'day') || {}).value || '';
  const mn = (m.match(/\d+/) || [''])[0], dn = (dd.match(/\d+/) || [''])[0];
  return (lunarCache[d] = mn && dn ? (/윤/.test(m) ? 'L' : '') + Number(mn) + '-' + Number(dn) : '');
}
export function occursOn(ev, d) {
  const s = ev.date; if (!s || d < s) return false;
  const r = ev.repeat;
  if (!r) return d <= (ev.end && ev.end > s ? ev.end : s);
  if (ev.until && d > ev.until) return false;
  if (ev.skip && ev.skip[d]) return false;
  if (r === 'lunar') return !!ev.lm && lunarMD(d) === ev.lm;
  if (r === 'weekly') return dayDiff(s, d) % 7 === 0;
  if (r === 'monthly') return d.slice(8) === s.slice(8);
  if (r === 'yearly') return d.slice(5) === s.slice(5);
  return d === s;
}

/* dates of one event whose reminder time has come (within the last hour) */
export function dueDates(id, ev, remind, nowMs) {
  const out = [];
  if (!ev || typeof ev !== 'object' || remind === '' || remind == null || !(String(remind) in REMIND)) return out;
  const today = kstDate(nowMs), mins = REMIND[String(remind)];
  {
    for (let i = -1; i <= 2; i++) {
      const d = addDays(today, i);
      if (!occursOn(ev, d)) continue;
      if (!ev.repeat && d !== ev.date) continue;            /* several-day events: remind once, for the first day */
      let fireAt;
      if (/^\d{1,2}:\d{2}$/.test(ev.time || '')) fireAt = Date.parse(d + 'T' + ev.time.padStart(5, '0') + ':00+09:00') - mins * 60000;
      else fireAt = mins === 1440 ? Date.parse(addDays(d, -1) + 'T20:00:00+09:00') : Date.parse(d + 'T08:00:00+09:00');
      if (fireAt <= nowMs && nowMs - fireAt <= WINDOW_MS) out.push({ key: id + '_' + d + '_' + mins, id, ev, date: d, fireAt });
    }
  }
  return out;
}
/* every device's own reminders that are due now */
export function dueReminders(events, rems, subs, nowMs) {
  const out = [];
  for (const [dev, map] of Object.entries(rems || {})) {
    if (!subs || !subs[dev] || !map || typeof map !== 'object') continue;
    for (const [id, remind] of Object.entries(map)) {
      for (const r of dueDates(id, events && events[id], remind, nowMs)) out.push(Object.assign(r, { dev, key: dev + '_' + r.key }));
    }
  }
  return out;
}

export function message(r, people, nowMs) {
  const ev = r.ev, today = kstDate(nowMs);
  const day = r.date === today ? '오늘' : r.date === addDays(today, 1) ? '내일' : fmtK(r.date);
  const who = ev.who && people && people[ev.who] ? people[ev.who].name : '';
  const body = [day + (ev.time ? ' ' + fmtTime(ev.time) : ''), who].filter(Boolean).join(' · ') + (ev.memo ? '\n' + String(ev.memo).split('\n')[0] : '');
  return { title: (ev.emoji ? ev.emoji + ' ' : '') + (ev.title || '일정'), body, tag: r.key, url: SITE_URL + '#cal' };
}

/* ---------- Firebase and delivery ---------- */
async function db(method, path, body) {
  const r = await fetch(DB_URL + path + '.json', { method, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!r.ok) throw new Error(method + ' ' + path + ' → ' + r.status);
  return r.json();
}
export async function push(sub, payload, privateKey) {
  const body = encrypt(JSON.stringify(payload), sub.keys.p256dh, sub.keys.auth);
  const r = await fetch(sub.endpoint, {
    method: 'POST',
    headers: { TTL: '86400', Urgency: 'high', 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', Authorization: vapidAuth(sub.endpoint, privateKey) },
    body
  });
  return r.status;
}

export async function main(nowMs = Date.now(), privateKey = process.env.VAPID_PRIVATE_KEY) {
  /* every run leaves a heartbeat so the page can show whether the reminder job is running */
  const lastBeat = await db('GET', '/push/beat').catch(() => null);
  const runs = (lastBeat && Array.isArray(lastBeat.runs) ? lastBeat.runs : []).filter(Number).concat(nowMs).slice(-8);
  if (!privateKey) {
    await db('PUT', '/push/beat', { at: nowMs, err: 'nokey', runs }).catch(() => {});
    console.log('VAPID_PRIVATE_KEY secret is missing. Add it under Settings → Secrets and variables → Actions.'); process.exitCode = 1; return;
  }
  const [events, people, subs, rems, sent, tests] = await Promise.all([
    db('GET', '/plan/events'), db('GET', '/plan/people'), db('GET', '/push/subs'), db('GET', '/push/rem'), db('GET', '/push/sent'), db('GET', '/push/tests')
  ]);
  const devices = Object.entries(subs || {}).filter(([, s]) => s && s.endpoint && s.keys && s.keys.p256dh && s.keys.auth);
  const gone = new Set(), log = { due: 0, sent: 0, failed: 0, tests: 0 };
  const mark = {};
  const deliver = async (id, s, payload) => {
    let status = 0;
    try {
      status = await push(s, payload, privateKey);
      mark['last/' + id] = { at: nowMs, title: payload.title, body: payload.body, status };
      if (status === 404 || status === 410) gone.add(id);
      else if (status >= 200 && status < 300) { log.sent++; return; }
      else console.log('push to ' + (s.name || id) + ' answered ' + status);
    } catch (e) { mark['last/' + id] = { at: nowMs, title: payload.title, body: payload.body, status: 'error' }; console.log('push to ' + (s.name || id) + ' failed: ' + e.message); }
    log.failed++;
  };

  const ok = Object.fromEntries(devices);
  for (const r of dueReminders(events, rems, ok, nowMs)) {
    if (sent && sent[r.key]) continue;
    log.due++;
    await deliver(r.dev, ok[r.dev], message(r, people, nowMs));
    mark['sent/' + r.key] = nowMs;
  }
  /* forget reminders for events that no longer exist */
  for (const [dev, map] of Object.entries(rems || {})) for (const id of Object.keys(map || {})) if (!events || !events[id]) mark['rem/' + dev + '/' + id] = null;
  for (const [id, t] of Object.entries(tests || {})) {
    const s = subs && subs[id];
    if (s && s.endpoint && t) { log.tests++; await deliver(id, s, { title: '우리 가족 달력', body: '테스트 알림이에요. ' + (s.name ? s.name + '에서 ' : '') + '알림이 잘 켜져 있어요.', tag: 'test', url: SITE_URL }); }
    mark['tests/' + id] = null;
  }
  for (const [key, at] of Object.entries(sent || {})) if (!(nowMs - Number(at) < KEEP_SENT_MS)) mark['sent/' + key] = null;
  for (const id of gone) {
    for (const k of Object.keys(mark)) if (k.startsWith('rem/' + id + '/')) delete mark[k];   /* one update may not touch a path and its parent */
    mark['subs/' + id] = null; mark['rem/' + id] = null; mark['last/' + id] = null;
  }
  mark['beat'] = { at: nowMs, err: '', runs, due: log.due, sent: log.sent, failed: log.failed };
  await db('PATCH', '/push', mark);
  console.log(`devices ${devices.length} · reminders due ${log.due} · tests ${log.tests} · delivered ${log.sent} · failed ${log.failed} · removed ${gone.size}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(e => { console.error(e); process.exitCode = 1; });
}