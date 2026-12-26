import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

// ---- protobuf mínimo (embutido) ----
function varint(value) {
  let n = BigInt(value);
  const bytes = [];
  do {
    let byte = Number(n & 0x7fn);
    n >>= 7n;
    if (n) byte |= 0x80;
    bytes.push(byte);
  } while (n);
  return Buffer.from(bytes);
}

function readVarint(buf, offset) {
  let value = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos++];
    value |= BigInt(byte & 0x7f) << shift;
    if (!(byte & 0x80)) return { value, offset: pos };
    shift += 7n;
    if (shift > 70n) throw new Error('varint excedeu 10 bytes');
  }
  throw new Error('varint truncado');
}

function fieldVarint(field, value) {
  return Buffer.concat([varint(field << 3), varint(value)]);
}

function fieldString(field, value) {
  const body = Buffer.from(String(value), 'utf8');
  return Buffer.concat([varint((field << 3) | 2), varint(body.length), body]);
}

function fieldBytes(field, value) {
  const body = Buffer.from(value);
  return Buffer.concat([varint((field << 3) | 2), varint(body.length), body]);
}

function fieldBool(field, value) {
  return fieldVarint(field, value ? 1 : 0);
}

function concat(parts) {
  return Buffer.concat(parts.filter(Boolean));
}

function buildMajorLogin({
  accountId = 1000000001n,
  token = `guest_access_${crypto.randomBytes(16).toString('hex')}`,
  ttl = 60 * 60 * 24 * 30,
  serverUrl = 'https://sigmaflash-assets.onrender.com/',
  region = 'BR',
} = {}) {
  // proto.MajorLoginRes:
  // 1 account_id, 2 lock_region, 3 noti_region, 4 ip_region,
  // 5 agora_environment, 6 new_active_region, 7 recommend_regions,
  // 8 token, 9 ttl, 10 server_url, 11 emulator_score,
  // 14 tp_url, 15 app_server_id, 16 ano_url, 17 ip_city,
  // 18 ip_subdivision.
  return concat([
    fieldVarint(1, accountId),
    fieldString(2, ''),
    fieldString(3, ''),
    fieldString(4, region),
    fieldString(5, ''),
    fieldString(6, region),
    fieldString(8, token),
    fieldVarint(9, ttl),
    fieldString(10, serverUrl),
    fieldVarint(11, 0),
    fieldString(14, ''),
    fieldVarint(15, 1),
    fieldString(16, ''),
    fieldString(17, region),
    fieldString(18, region),
  ]);
}

function buildMajorRegister({
  accountId = 1000000001n,
  nickname = 'Guest0001',
} = {}) {
  // proto.MajorRegisterRes: account_id, first_game_open,
  // br_tutorial_open, cs_tutorial_open, cs_abtest,
  // basic_guide_open, is_nickname_success, nickname.
  return concat([
    fieldVarint(1, accountId),
    fieldBool(2, true),
    fieldBool(3, true),
    fieldBool(4, false),
    fieldBool(5, false),
    fieldBool(6, true),
    fieldBool(7, true),
    fieldString(8, nickname),
  ]);
}

function buildGenerateNickname({ nickname = `Guest${Date.now().toString().slice(-4)}` } = {}) {
  // proto.CSGenerateNicknameRes: nickname = field 1.
  return fieldString(1, nickname);
}

function parseMessage(buffer) {
  const buf = Buffer.from(buffer);
  const fields = [];
  let offset = 0;
  while (offset < buf.length) {
    const key = readVarint(buf, offset);
    offset = key.offset;
    const field = Number(key.value >> 3n);
    const wire = Number(key.value & 7n);
    if (!field) throw new Error(`campo protobuf inválido em ${offset}`);

    if (wire === 0) {
      const item = readVarint(buf, offset);
      offset = item.offset;
      fields.push({ field, wire, value: item.value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(item.value) : item.value });
    } else if (wire === 2) {
      const length = readVarint(buf, offset);
      offset = length.offset;
      const end = offset + Number(length.value);
      if (end > buf.length) throw new Error('campo protobuf truncado');
      const raw = buf.subarray(offset, end);
      offset = end;
      fields.push({ field, wire, bytes: raw, value: raw.toString('utf8') });
    } else if (wire === 1) {
      if (offset + 8 > buf.length) throw new Error('fixed64 truncado');
      fields.push({ field, wire, bytes: buf.subarray(offset, offset + 8) });
      offset += 8;
    } else if (wire === 5) {
      if (offset + 4 > buf.length) throw new Error('fixed32 truncado');
      fields.push({ field, wire, bytes: buf.subarray(offset, offset + 4) });
      offset += 4;
    } else {
      throw new Error(`wire type não suportado: ${wire}`);
    }
  }
  return fields;
}

function readMajorLogin(buffer) {
  const out = {};
  for (const item of parseMessage(buffer)) {
    const name = {
      1: 'account_id', 2: 'lock_region', 3: 'noti_region', 4: 'ip_region',
      5: 'agora_environment', 6: 'new_active_region', 7: 'recommend_regions',
      8: 'token', 9: 'ttl', 10: 'server_url', 11: 'emulator_score',
      14: 'tp_url', 15: 'app_server_id', 16: 'ano_url', 17: 'ip_city', 18: 'ip_subdivision',
    }[item.field] || `field_${item.field}`;
    if (item.field === 7) (out[name] ||= []).push(item.value);
    else out[name] = item.value;
  }
  return out;
}

function readNickname(buffer) {
  const field = parseMessage(buffer).find((item) => item.field === 1);
  return field?.value || '';
}


const HOST = process.env.HOST || '0.0.0.0';
// A ShardCloud deste projeto publica HTTP/HTTPS e WebSocket pela porta 80.
// PORT continua configurável para testes locais ou plataformas que injetam
// outra porta no ambiente.
const PORT = Number(process.env.PORT || 80);
const TCP_REGION_PORT = Number(process.env.TCP_REGION_PORT || 10086);
const TCP_LOBBY_PORT = Number(process.env.TCP_LOBBY_PORT || 10087);
const PUBLIC_TCP_HOST = process.env.PUBLIC_TCP_HOST || process.env.SHARD_HOST || 'sigmaflash-assets.onrender.com';
const CONNECTION_ADDRESS = process.env.CONNECTION_ADDRESS || `${PUBLIC_TCP_HOST}:${TCP_LOBBY_PORT}`;
// Publicamente a ShardCloud expõe somente HTTP/HTTPS; 10087 é apenas o
// listener interno. O cliente recebe esta porta lógica para selecionar o
// caminho /tcp/lobby, enquanto o transporte físico usa WSS em 443.
const PUBLIC_LOBBY_ADDRESS = process.env.PUBLIC_LOBBY_ADDRESS || `${PUBLIC_TCP_HOST}:80`;
const SERVICE = process.env.MOCK_ISSUER || 'rea-guest-server';
const TOKEN_TTL_SECONDS = Number(process.env.TOKEN_TTL_SECONDS || 60 * 60 * 24 * 30);
// Stateless tokens: the secret must stay the same across restarts, otherwise every saved
// session fails /oauth/token/inspect (401) and the SDK forces a new guest login.
const SECRET = process.env.MOCK_SECRET || 'rea-guest-server-dev-secret-v2';
const PLATFORM_GUEST = 4;

// In-memory view for /debug only. Tokens do NOT depend on it.
const seen = new Map();
const requestLog = [];
const REQUEST_LOG_MAX = 1000;

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

function sign(kind, payload) {
  return crypto.createHmac('sha256', SECRET).update(`${kind}.${payload}`).digest('base64url').slice(0, 24);
}

function makeToken(kind, openId, exp) {
  const payload = `${exp}.${Buffer.from(openId, 'utf8').toString('base64url')}`;
  return `${kind}_${payload}.${sign(kind, payload)}`;
}

function parseToken(kind, token) {
  if (typeof token !== 'string' || !token.startsWith(`${kind}_`)) return null;
  // base64url may contain "_" and "-", so only "." separates the fields.
  const parts = token.slice(kind.length + 1).split('.');
  if (parts.length !== 3) return null;
  const [exp, openB64, sig] = parts;
  const payload = `${exp}.${openB64}`;
  const expected = sign(kind, payload);
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig, 'utf8'), Buffer.from(expected, 'utf8'))) return null;
  if (!Number.isFinite(Number(exp)) || Number(exp) < nowSeconds()) return null;
  return { openId: Buffer.from(openB64, 'base64url').toString('utf8'), exp: Number(exp) };
}

function isLegacyAccessToken(token) {
  // The first working mock issued opaque guest_access_<random> tokens without an HMAC.
  // They have no open_id encoded, so inspection returns a neutral success object; the SDK
  // keeps its locally stored session instead of treating it as an invalid session.
  return typeof token === 'string' && /^guest_access_[A-Za-z0-9_-]{20,80}$/.test(token) && !token.includes('.');
}

function value(source, ...keys) {
  for (const key of keys) {
    const candidate = source?.[key];
    if (candidate !== undefined && candidate !== null && candidate !== '') return candidate;
  }
  return undefined;
}

function accountFor(openId) {
  const account = {
    open_id: String(openId),
    platform: PLATFORM_GUEST,
    main_platform: PLATFORM_GUEST,
    provider: 'GUEST',
  };
  if (!seen.has(account.open_id)) seen.set(account.open_id, { ...account, first_seen: new Date().toISOString() });
  return account;
}

function newOpenId(input) {
  const requested = value(input, 'open_id', 'openID', 'openId', 'guest_id', 'guestId');
  if (requested) return String(requested);
  const device = value(input, 'device_id', 'deviceId', 'device');
  // Same device -> same guest account, so a re-login after a restart keeps the same open_id.
  if (device) return 'guest_' + crypto.createHash('sha256').update(`dev:${device}`).digest('hex').slice(0, 32);
  return 'guest_' + crypto.randomBytes(16).toString('hex');
}

function issue(account) {
  const exp = nowSeconds() + TOKEN_TTL_SECONDS;
  return {
    account,
    accessToken: makeToken('guest_access', account.open_id, exp),
    refreshToken: makeToken('guest_refresh', account.open_id, exp),
    expiryTime: exp,
  };
}

// Shape read by com/beetalk/sdk/g.smali (Y) and g$a.smali: open_id, access_token, expiry_time, platform,
// and on errors the string field "error". No "error" key on success.
function tokenResponse(token, extra = {}) {
  const { account, accessToken, refreshToken, expiryTime } = token;
  return {
    code: 0,
    err_code: 0,
    errCode: 0,
    message: 'OK',
    success: true,
    open_id: account.open_id,
    access_token: accessToken,
    refresh_token: refreshToken,
    expiry_time: expiryTime,
    platform: PLATFORM_GUEST,
    main_platform: PLATFORM_GUEST,
    provider: 'GUEST',
    openID: account.open_id,
    openId: account.open_id,
    accessToken,
    refreshToken,
    mainPlatform: PLATFORM_GUEST,
    mock: true,
    service: SERVICE,
    ...extra,
  };
}

function invalidToken(res, kind = 'access') {
  // SDK maps "invalid_grant" -> try refresh_token; "error_token_session" -> clear local session.
  return sendJson(res, 401, { code: 401, err_code: 401, errCode: 401, success: false, error: kind === 'refresh' ? 'invalid_grant' : 'invalid_token', message: 'Invalid or expired token', mock: true });
}

function bearer(req, input) {
  const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  return header || String(value(input, 'access_token', 'accessToken', 'token') || '');
}

function sessionFromRequest(req, input) {
  const access = parseToken('guest_access', bearer(req, input));
  if (access) return { account: accountFor(access.openId), accessToken: bearer(req, input), refreshToken: null, expiryTime: access.exp };
  return null;
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'content-type, authorization, x-requested-with',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
  });
  res.end(body);
}

function sendProto(res, buf) {
  res.writeHead(200, {
    'content-type': 'application/octet-stream',
    'content-length': buf.length,
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
  });
  res.end(buf);
}

const nicknames = new Map();
function protoAccount(req, input) {
  const session = sessionFromRequest(req, input);
  const openId = session ? session.account.open_id : newOpenId(input);
  const m = /^guest_(\d+)$/.exec(openId);
  const id = m ? BigInt(m[1]) : BigInt('0x' + crypto.createHash('sha256').update(openId).digest('hex').slice(0, 8)) + 1000000000n;
  return { openId, accountId: id, token: session ? session.accessToken : issue(accountFor(openId)).accessToken };
}

function escapeHtml(v) {
  return String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function parseBody(raw, contentType = '') {
  if (!raw) return {};
  if (contentType.includes('application/json')) {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch { return {}; }
  }
  try { return Object.fromEntries(new URLSearchParams(raw)); } catch { return {}; }
}

function mergeInput(body, url) {
  const merged = { ...Object.fromEntries(url.searchParams.entries()), ...(body || {}) };
  for (const key of ['guest_account_info', 'guestAccountInfo', 'data']) {
    const nested = merged[key];
    if (nested && typeof nested === 'object') Object.assign(merged, nested);
    else if (typeof nested === 'string') {
      try { Object.assign(merged, JSON.parse(nested)); } catch { /* opcional */ }
    }
  }
  return merged;
}

function recordRequest(req, url, rawBody, status) {
  const auth = String(req.headers.authorization || '');
  const entry = {
    at: new Date().toISOString(),
    method: req.method,
    path: url.pathname + (url.search ? url.search.replace(/token=[^&]{8}[^&]*/i, 'token=<oculto>') : ''),
    status,
    contentType: req.headers['content-type'] || '',
    userAgent: String(req.headers['user-agent'] || '').slice(0, 160),
    authorization: auth ? `${auth.slice(0, 18)}...` : '',
    body: String(rawBody || '').replace(/"(access|refresh)_?[tT]oken":"[^"]+"/g, '"$1Token":"<oculto>"').slice(0, 2000),
  };
  requestLog.push(entry);
  if (requestLog.length > REQUEST_LOG_MAX) requestLog.shift();
  console.log(`[${entry.at}] ${entry.method} ${entry.path} -> ${status} ua="${entry.userAgent}"`);
}

function debugPanel(res) {
  const rows = requestLog.slice(-300).reverse().map((e) => `
    <tr><td>${e.at.slice(11, 19)}</td><td>${e.method}</td><td>${escapeHtml(e.path)}</td>
    <td>${e.status}</td><td>${escapeHtml(e.contentType)}</td><td><code>${escapeHtml(e.body)}</code></td></tr>`).join('');
  const html = `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="3">
<title>Guest server - requests</title>
<style>body{font:13px/1.4 system-ui;margin:16px}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #ccc;padding:4px 6px;vertical-align:top}code{white-space:pre-wrap;word-break:break-all}</style>
<h3>Requisições recebidas (${requestLog.length})</h3><p>Atualiza a cada 3 s. Teste: <a href="/health">/health</a> · <a href="/debug/requests">/debug/requests</a> (JSON)</p>
<table><tr><th>hora</th><th>método</th><th>caminho</th><th>status</th><th>content-type</th><th>body</th></tr>${rows || '<tr><td colspan=6>nenhuma requisição ainda</td></tr>'}</table>`;
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  res.end(html);
}

function normalizePath(pathname) {
  const path = pathname.replace(/\/+/g, '/').replace(/\/$/, '');
  return path || '/';
}

const STATIC_ROOT = path.resolve(process.env.STATIC_ROOT || path.join(process.cwd(), 'assets'));
const SERVER_DIR = path.dirname(new URL(import.meta.url).pathname);
const VERSION_INFO = process.env.VERSION_INFO || '1.0.113';
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || 'https://sigmaflash-assets.onrender.com';
// GOP pages remain on Netlify, while the Unity asset paths are served by Render.
// Keeping these bases separate avoids advertising a 404 host as asset_url.
const PUBLIC_GOP_URL = process.env.PUBLIC_GOP_URL || 'https://zingy-centaur-22f2c6.netlify.app';
const PUBLIC_ASSET_URL = process.env.PUBLIC_ASSET_URL || PUBLIC_BASE_URL;
const FILE_INFO_PATH = path.join(STATIC_ROOT, 'android', 'fileinfo');
const FILE_INFO_LOCAL_PATH = path.join(SERVER_DIR, 'assets', 'android', 'fileinfo');
// Render deployments that contain only server.js may not include assets/android/fileinfo.
// Keep the verified manifest available so the legacy ver.php response remains complete.
const FILE_INFO_FALLBACK_B64 = 'Z2FtZWFzc2V0YnVuZGxlcyxMcFNhSlZmZUZ4UTlKTXB2Ym5heThUcFJtUlE9LDU5OTcsMCxPcXFab3dmOEV6bFNGd2cxYVRrMlN1MDZ4TWc9LDIyNTEsVHJ1ZSwwCnd3aXNlX2F1ZGlvcmVzLGVveldvaXhIM3UreGdzSVd4VDBDeWtacWlkST0sNDAxNDQyMjMsMCxwSmxkelMvcm5ySFhLOHY1cWtneFBvWTJmLzA9LDM4NzMxMzU4LFRydWUsMAphdmF0YXIvYXNzZXRpbmRleGVyLExMVzFnNjMxcHJLUTVMeWJVZVhZN3p3dXY5ST0sMzY3OTcsMCxnWEZOc0pVWlcwcUoxVmdmc2JHM21CZnJ6QnM9LDEzMjYyLFRydWUsMApjb2RlcGF0Y2gvYXNzZW1ibHktY3NoYXJwLXBhdGNoLGJtdm5jbjRSZ1kxeEFpaENmV2JvWWZpYytTTT0sNDQ1NywwLEFvMFlFYlNucTZwNithdzVMT0xGb1RqSXBwcz0sOTM0LFRydWUsMApjb25maWcvY2xvdGhlc3JlY2lwZXMsUXZnb3JjUkxkR1NxeUFNN2hCeFV2ZzNUd2swPSw0NDI1LDAsQXVBNXc1SWVjYjl6VkRBYUdQN0k5T0NlTEtrPSw5MzEsVHJ1ZSwwCmNvbmZpZy9jbG90aGVzcmVjaXBlc2J5dGVzLFdGQlF1bUQ5R216dUVxNGV4U3FkWDFHaC9zQT0sNzEyNSwwLG9zTWZVQTJjLy9sc29BUUR2ekFuWEZpMG0zND0sMjU3NSxUcnVlLDAKY29uZmlnL2Nsb3RoZXNzbG90b3ZlcmxheXMsZVpJZlE5elhSMXZaK1RuUS9ld3BjOTIxaUNnPSw2NzYxLDAsaytDYWJnT2lSU3d3ZGM2UWNRb0RObjZhQ1IwPSwyNjA2LFRydWUsMApjb25maWcvZ2FtZXZhcixHRGQwaUI3T3owNlJNcUNWNjF3dCt5cUloeHc9LDQ4ODY1LDAsaTlYdnFyaHpXUm9mZUUwbzc1UlVBNHllNnh3PSw0NTU5MCxUcnVlLDAKY29uZmlnL2l0ZW1ob3RmaXgsL01lY3FrQU0xaUxiQm1kbG95V3N1akJVUzVBPSw1NzAxLDAsczM2SDM5V1BsTWpJdVpGdEJ2YjV0OEprZXBnPSwyMzIyLFRydWUsMApjb25maWcvbWFpbGNvbnRlbnQsRGordkFWTGQ0T21ZY1VmTjJOME9xeVBTMjdRPSw3NzgxLDAsMytEV3RiT1hzMkhRNEwrUTJ4UUQ1cXpwbGNBPSw0NDI5LFRydWUsMApjb25maWcvcmVzY29uZixXaVFlNjZ3Sy9vWXZpTWtHNEY1WU4zS1NXV289LDEwODg4NTQsMCx1R3NjZEFMbGdvWHV2MHJGelNPSVkyZWMyL2c9LDE5NDY5NyxUcnVlLDAKaGQvY29uZmlnL3Jlc2NvbmYscnJBRkdXbVhvaHJOeHUwQzlPOFlEQzBxNTdzPSw1MDcxMywwLGlQaTlWa3EyQ0dqWFBPeWI4bGpRSzZiMURlZz0sNjkzMSxUcnVlLDAKaGQvY29uZmlnL3Jlc2NvbmZfd3dpc2Usc2pkSEZ6dzBvRTZZOVFsT05HS095UHR5Q1JZPSwyMjY2MTgsMCw3bFRHSlp2U3hRZTNKT1pyWExzdUtVME1Pc2s9LDE3NTY5LFRydWUsMApsb2NhbGl6YXRpb24vbG9jYWJjb25mLC93NE9vc2Z1L05oZDBvZ2ZKbXhGT3A5VG1EMD0sNTc3MywwLE1SQUdjUG1wWDhOcDJuT2JkVVBhUzBJT1hEUT0sMTMwMixUcnVlLDAKbG9jYWxpemF0aW9uL2xvY2hvdGZpeCxYY2dZLytaSGoyL0NnTWFrZVBFS2JoYzR3cmc9LDExODg2NiwwLFRmdDVrejZ1WHMwbUdwd1ZwMXJzOXpkSzc5dz0sNDE2MDAsVHJ1ZSwwCm1haW4vZ2FtZWVudHJ5LEI0bnNVNGlYTDZ5V0xXRFMxWVA0L210R29hND0sMTI5MzcsMCxEVGhsQUVvNHRvYTVtSU9aNm9xRmdtejN0dms9LDM0MjAsVHJ1ZSwwCnVpL3VpbG9iYnlncm91cG5ldywrLy9lSDRxTTY4bW8wdHduL3ZXT2tsUTY4dm89LDExOTE3NzYsMCxlNmNYVFUyYkMvMGo3d0N0bVFZeFlVR0V2Mms9LDUzMjcwMyxUcnVlLDAKdWkvdWlwcm9maWxlZmlnaHRkYXRhaXRlbSxIUlNZZkRRdXpWRlBFckN1eU5wbkZBN2J4WjA9LDE0NzM1MTksMCxmMUhsUWNEaTJjZnFhZWNCWTZUK3A3a2FKT2c9LDQ1MjM1OSxUcnVlLDAKdWkvYXRsYXMvaG90Zml4L3VpX2hvdGZpeF9pY29uXzQyLHF3dXFiNjcyZXI2V2x6M2NXSDg3MlAxdHljND0sNjE3NywwLEgzcXVlNmZnVkd4dUJsYU9IOStXR2hMZENVOD0sMjE0MyxUcnVlLDAKdWkvc2V0dGluZy91aW9wZXJhdGlvbnNldHRpbmcsWk5PYXJSTWRBdzlnRXY1L1R5RHpPZGMwVmxzPSw0NDg4NzEsMCxuSlEyenlmazVlaU9zNkxHTkZTTVhSOXRVYmM9LDI3MDMyMixUcnVlLDAK';
const FILE_INFO_FALLBACK = Buffer.from(FILE_INFO_FALLBACK_B64, 'base64').toString('utf8').trim();
const APK_DOWNLOAD_URL = process.env.APK_DOWNLOAD_URL || 'https://private-us-east-1.manuscdn.com/user_upload_by_module/session_file/310519664169911294/xwxQTnzTMUPrWsSN.apk?Expires=1798827761&Signature=oVWgW-FVQRxt5qUfKYi48ap7WQ-YKBURbDTUA5DcMOJVPFO6PO292TWIJ6ewokS4unSBCp3jbOB12xnwBVfvePcjHFLCVhinQc~GhdIS6ubyj~C5owt4zIogC90nhwNO3P1pqcGNSahJ9S5y-i1LAjUpitSGIF2DD6H2fBCiynKOLO1U4VuKUKKHeUec9veKYBTli8-A~2VfQOb4NlPPv-zu-kqTjWESH~7xEMonWbfvfUrnFLRPVm2~XLBY3e1qY~nXgh3oK2Hc3Wuya-UZlNzt~GGf6ZnvcWPfllpaxvpNFcFGydg-LIQR-BUw-njC3V2Z4XOUvlfdZmpKBoDnPQ__&Key-Pair-Id=K10M74EMLURLMC';
function extractBundledResourceZips() {
  const roots = [process.cwd(), path.join(process.cwd(), 'assets'), path.join(process.cwd(), 'resource-parts')];
  const found = new Set();
  for (const root of roots) {
    let names = [];
    try { names = fs.readdirSync(root, { withFileTypes: true }); } catch { continue; }
    for (const entry of names) {
      if (entry.isFile() && /^resources-part-\d+\.zip$/i.test(entry.name)) found.add(path.join(root, entry.name));
    }
  }
  for (const archive of found) {
    try {
      fs.mkdirSync(STATIC_ROOT, { recursive: true });
      execFileSync('unzip', ['-oq', archive, '-d', STATIC_ROOT], { stdio: 'ignore' });
      console.log(`[assets] extracted ${path.basename(archive)} -> ${STATIC_ROOT}`);
    } catch (error) {
      console.log(`[assets] extraction pending ${path.basename(archive)}: ${error.message}`);
    }
  }
}
extractBundledResourceZips();
function extractSplitSigmaxAssets() {
  const bundle = path.join(STATIC_ROOT, 'gameassetbundles', 'gameassetbundles.OqqZowf8EzlSFwg1aTk2Su06xMg~3D');
  const extractor = ['extract.js', 'extract-assets.mjs']
    .map((name) => path.join(process.cwd(), name))
    .find((candidate) => fs.existsSync(candidate));
  const part1 = path.join(process.cwd(), 'sigmax-assets-part1.zip');
  const part2 = path.join(process.cwd(), 'sigmax-assets-part2.zip');
  if (fs.existsSync(bundle) || !extractor || !fs.existsSync(part1) || !fs.existsSync(part2)) return;
  try {
    execFileSync(process.execPath, [extractor], { cwd: process.cwd(), stdio: 'inherit' });
    console.log(`[assets] split archives extracted -> ${STATIC_ROOT}`);
  } catch (error) {
    console.log(`[assets] split archive extraction failed: ${error.message}`);
  }
}
extractSplitSigmaxAssets();
const MIME_TYPES = {
  '.json': 'application/json', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp',
  '.bundle': 'application/octet-stream', '.assets': 'application/octet-stream',
  '.resource': 'application/octet-stream', '.resS': 'application/octet-stream',
  '.dat': 'application/octet-stream', '.bytes': 'application/octet-stream',
};

function proxyAssetFromNetlify(res, requestPath) {
  let relative = requestPath;
  if (relative.startsWith('/live/android/')) relative = relative.slice('/live/android/'.length);
  else if (relative.startsWith('/live/')) relative = relative.slice('/live/'.length);
  else return false;
  const target = new URL(`${PUBLIC_ASSET_URL.replace(/\/$/, '')}/${relative}`);
  const upstream = https.get(target, { headers: { 'user-agent': 'sigmax-render-asset-proxy/1.0' } }, (upstreamRes) => {
    const headers = {
      'content-type': upstreamRes.headers['content-type'] || 'application/octet-stream',
      'cache-control': upstreamRes.headers['cache-control'] || 'public, max-age=3600',
      'access-control-allow-origin': '*',
    };
    if (upstreamRes.headers['content-length']) headers['content-length'] = upstreamRes.headers['content-length'];
    res.writeHead(upstreamRes.statusCode || 502, headers);
    upstreamRes.pipe(res);
  });
  upstream.on('error', (error) => {
    if (!res.headersSent) sendJson(res, 502, { code: 502, success: false, message: `asset proxy failed: ${error.message}` });
    else res.destroy(error);
  });
  return true;
}

// Serve os arquivos do jogo direto do disco, sem proxy para o próprio servidor.
function serveLiveFile(res, requestPath) {
  let rel;
  try { rel = decodeURIComponent(requestPath); } catch { return false; }
  rel = rel.replace(/^\/(assets|live)(?=\/)/, '').replace(/^\/android(?=\/)/, '').slice(1);
  const roots = [STATIC_ROOT, path.join(STATIC_ROOT, 'android'), path.join(SERVER_DIR, 'assets', 'android')];
  for (const root of roots) {
    for (const dir of ['', 'gameassetbundles']) {
      const base = path.resolve(root, dir);
      const file = path.resolve(base, rel);
      if (!file.startsWith(base + path.sep)) continue;
      let stat;
      try { stat = fs.statSync(file); } catch { continue; }
      if (!stat.isFile()) continue;
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': stat.size, 'access-control-allow-origin': '*' });
      fs.createReadStream(file).pipe(res);
      return true;
    }
  }
  console.log(`[assets] ARQUIVO NAO ENCONTRADO: ${requestPath}`);
  return false;
}

function serveStaticAsset(res, requestPath) {
  const prefixes = requestPath.startsWith('/assets/')
    ? ['/assets/']
    : requestPath.startsWith('/bin/') || requestPath.startsWith('/Bin/')
      ? ['/', '/assets/']
      : [];
  const isFileInfoPath = requestPath === '/fileinfo' || requestPath === '/android/fileinfo' || requestPath === '/assets/android/fileinfo' || requestPath === '/live/fileinfo' || requestPath === '/live/android/fileinfo';
  const isLocalBundlePath = requestPath.startsWith('/live/android/gameassetbundles/');
  if (requestPath.startsWith('/live/') && !isFileInfoPath && !/\/(ver\.php|version\.php|versioninfo)$/.test(requestPath) && serveLiveFile(res, requestPath)) return true;
  if (requestPath === '/fileinfo' || requestPath === '/android/fileinfo' || requestPath === '/assets/android/fileinfo') return serveStaticAsset(res, '/live/fileinfo');
  if (requestPath === '/versioninfo' || requestPath === '/android/versioninfo' || requestPath === '/assets/android/versioninfo' || requestPath === '/live/versioninfo' || requestPath === '/live/android/versioninfo') {
    const body = Buffer.from(VERSION_INFO + '\n', 'utf8');
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'content-length': body.length, 'cache-control': 'no-store', 'access-control-allow-origin': '*' });
    res.end(body);
    return true;
  }
  if (isFileInfoPath) {
    let body;
    try {
      body = fs.readFileSync(FILE_INFO_PATH);
    } catch (error) {
      try {
        body = fs.readFileSync(FILE_INFO_LOCAL_PATH);
      } catch (localError) {
        console.log(`[assets] fileinfo unavailable; using embedded manifest: ${localError.message}`);
        body = Buffer.from(FILE_INFO_FALLBACK, 'utf8');
      }
    }
    if (body.length && body[body.length - 1] !== 0x0a) body = Buffer.concat([body, Buffer.from('\n')]);
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'content-length': body.length, 'cache-control': 'no-store', 'access-control-allow-origin': '*' });
    res.end(body);
    return true;
  }
  if (requestPath.startsWith('/live/android/gameassetbundles/')) {
    const rel = requestPath.slice('/live/android/gameassetbundles/'.length);
    for (const dirname of ['gameassetbundles', 'gameassetsbundlers']) {
      const candidate = path.resolve(STATIC_ROOT, dirname, rel);
      try {
        const stat = fs.statSync(candidate);
        if (stat.isFile()) {
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': stat.size, 'cache-control': 'public, max-age=3600', 'access-control-allow-origin': '*' });
          fs.createReadStream(candidate).pipe(res);
          return true;
        }
      } catch {}
    }
  }
  if (requestPath.startsWith('/live/')) {
    const rel = requestPath.slice('/live/'.length);
    const candidates = [
      path.resolve(STATIC_ROOT, rel),
      path.resolve(STATIC_ROOT, 'android', rel),
      path.resolve(STATIC_ROOT, 'gameassetbundles', rel),
      path.resolve(STATIC_ROOT, 'gameassetsbundlers', rel),
    ];
    for (const candidate of candidates) {
      try {
        const stat = fs.statSync(candidate);
        if (stat.isFile()) {
          res.writeHead(200, { 'content-type': MIME_TYPES[path.extname(candidate)] || 'application/octet-stream', 'content-length': stat.size, 'cache-control': 'public, max-age=3600', 'access-control-allow-origin': '*' });
          fs.createReadStream(candidate).pipe(res);
          return true;
        }
      } catch {}
    }
  }
  if (requestPath.startsWith('/gameassetbundles/')) {
    const rel = requestPath.slice('/gameassetbundles/'.length);
    for (const dirname of ['gameassetbundles', 'gameassetsbundlers']) {
      const candidate = path.resolve(STATIC_ROOT, dirname, rel);
      try {
        const stat = fs.statSync(candidate);
        if (stat.isFile()) {
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': stat.size, 'cache-control': 'public, max-age=3600', 'access-control-allow-origin': '*' });
          fs.createReadStream(candidate).pipe(res);
          return true;
        }
      } catch {}
    }
  }
  if (!prefixes.length) return false;
  for (const prefix of prefixes) {
    const relative = prefix === '/' ? requestPath.slice(1) : requestPath.slice(prefix.length);
    for (const rel of [relative, relative.replace(/^Bin\//, 'bin/'), relative.replace(/^bin\//, 'Bin/')]) {
      const candidate = path.resolve(STATIC_ROOT, rel);
      if (candidate !== STATIC_ROOT && !candidate.startsWith(`${STATIC_ROOT}${path.sep}`)) continue;
      let stat;
      try { stat = fs.statSync(candidate); } catch { stat = null; }
      if (!stat || !stat.isFile()) continue;
      const type = MIME_TYPES[path.extname(candidate)] || 'application/octet-stream';
      res.writeHead(200, { 'content-type': type, 'content-length': stat.size, 'cache-control': 'public, max-age=3600', 'access-control-allow-origin': '*' });
      fs.createReadStream(candidate).pipe(res);
      return true;
    }
  }
  return false;
}

function handle(req, res, rawBody) {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const path = normalizePath(url.pathname);

  if (path !== '/debug' && path !== '/debug/requests') {
    res.on('finish', () => recordRequest(req, url, rawBody, res.statusCode));
  }

  if (req.method === 'OPTIONS') return sendJson(res, 204, {});
  if (req.method === 'GET' && path === '/debug') return debugPanel(res);
  if (req.method === 'GET' && path === '/debug/requests') return sendJson(res, 200, { count: requestLog.length, requests: requestLog.slice(-500) });
  if (req.method === 'GET' && path === '/') {
    return sendJson(res, 200, { code: 0, success: true, version: VERSION_INFO, version_info: VERSION_INFO, gop_url: `${PUBLIC_GOP_URL}/`, gop_root_url: `${PUBLIC_GOP_URL}/`, asset_url: `${PUBLIC_BASE_URL}/`, update_url: `${PUBLIC_GOP_URL}/`, server_url: PUBLIC_BASE_URL, mock: true });
  }
  if (req.method === 'GET' && path === '/diag/retrieve') {
    console.log('[diag] RetrieveVerInfo reached RequestGet');
    return sendJson(res, 200, { code: 0, success: true, version: VERSION_INFO, version_info: VERSION_INFO, gop_url: `${PUBLIC_GOP_URL}/`, gop_root_url: `${PUBLIC_GOP_URL}/`, asset_url: `${PUBLIC_BASE_URL}/`, update_url: `${PUBLIC_GOP_URL}/`, server_url: PUBLIC_BASE_URL, diagnostic: 'retrieve-request-reached', mock: true });
  }
  // Keep the response as the stable numeric legacy value while the launcher
  // callback is handled separately in the client-side flow.
  if (req.method === 'GET' && (path === '/live/ver.php' || path === '/live/version.php' || path === '/live/checkversion')) {
    const base = `${PUBLIC_BASE_URL.replace(/\/$/, '')}/`;
    return sendJson(res, 200, {
      code: 0,
      is_server_open: true,
      is_firewall_open: false,
      is_review_server: false,
      remote_version: url.searchParams.get('version') || VERSION_INFO,
      cdn_url: `${base}live/`,
      backup_cdn_url: `${base}live/`,
      img_cdn_url: `${base}live/`,
      server_url: base,
      force_to_restart_app: false,
      is_update_btn_show: false,
      use_login_optional_download: false,
      use_background_download: false,
      // Campos do HttpVerInfo encontrados no APK (tipos estimados).
      country_code: 'BR',
      client_ip: String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(),
      remote_option_version: '',
      billboard_cdn_url: '',
      billboard_bg_url: '',
      patchnote_url: '',
      appstore_url: '',
      need_track_hotupdate: false,
      min_hint_size: 0,
      gdpr_version: 0,
      maintenance_announcement: '',
      maintenance_region: '',
      need_check_ip_list: [],
      core_ip_list: [],
      billboard_msg: '',
      web_url: '',
      max_store: '',
      max_web: '',
      max_video: '',
      test_url: '',
      use_backgound_download_mem_thredshold: 0,
      login_download_optionalpack: '',
      network_log_server: '',
      web_log_server: '',
      login_failed_count: 0,
      core_url: base,
      is_use_multi_download: false,
      use_background_download_lobby: false,
      sigma_login: true,
      sigma_switch: false,
      enable_clear_mem_when_autopause: false,
      space_required_in_GB: 0,
      sigma_backup_url: base,
    });
  }
  if (req.method === 'GET' && (path === '/health' || path === '/healthz')) {
    return sendJson(res, 200, { ok: true, service: SERVICE, stateless_tokens: true, tcp_region_port: TCP_REGION_PORT, tcp_lobby_port: TCP_LOBBY_PORT, connection_address: CONNECTION_ADDRESS, accounts: seen.size, tcp: tcpStats, time: new Date().toISOString() });
  }
  if (req.method === 'GET' && path === '/debug/tcp') {
    return sendJson(res, 200, { ok: true, service: SERVICE, tcp: tcpStats, time: new Date().toISOString() });
  }
  if (req.method === 'GET' && (path === '/api' || path === '/api/' || path === '/api/config' || path === '/api/version' || path === '/live' || path === '/live/' || path === '/live/main/')) {
    return sendJson(res, 200, { code: 0, success: true, version: VERSION_INFO, version_info: VERSION_INFO, gop_url: `${PUBLIC_GOP_URL}/`, gop_root_url: `${PUBLIC_GOP_URL}/`, asset_url: `${PUBLIC_BASE_URL}/`, update_url: `${PUBLIC_GOP_URL}/`, server_url: PUBLIC_BASE_URL, mock: true });
  }
  if (req.method === 'GET' && (path === '/download.apk' || path === '/SIGMAX-BETA-TESTE.apk')) {
    res.writeHead(302, { location: APK_DOWNLOAD_URL, 'cache-control': 'no-store' });
    return res.end();
  }
  if (req.method === 'GET' && serveStaticAsset(res, path)) return;
  if (req.method !== 'GET' && req.method !== 'POST') {
    return sendJson(res, 405, { code: 405, errCode: 405, success: false, message: 'Method not allowed', mock: true });
  }

  const input = mergeInput(parseBody(rawBody, String(req.headers['content-type'] || '')), url);

  // Guest login (com.garena.sdkunity.Login, guest = 4)
  if (path === '/oauth/guest/register') {
    // uid estável derivado da senha enviada pelo SDK.
    const seed = String(value(input, 'password') || crypto.randomBytes(16).toString('hex'));
    const uid = crypto.createHash('sha256').update(seed).digest().readUInt32BE(0) + 1000000000;
    return sendJson(res, 200, tokenResponse(issue(accountFor(`guest_${uid}`)), { uid, registered: true }));
  }
  if (path === '/oauth/guest/token/grant') {
    const uid = value(input, 'uid');
    return sendJson(res, 200, tokenResponse(issue(accountFor(uid ? `guest_${uid}` : newOpenId(input))), { granted: true }));
  }
  if (path === '/game/guest/bind') {
    const session = sessionFromRequest(req, input) || issue(accountFor(newOpenId(input)));
    return sendJson(res, 200, tokenResponse(session, { bound: true }));
  }

  // /oauth/token with grant_type=refresh_token is the refresh call (com/beetalk/sdk/z/h/b.smali p()).
  if (path === '/oauth/token' || path === '/oauth/token/refresh' || path === '/oauth/guest/refresh') {
    const refreshToken = String(value(input, 'refresh_token', 'refreshToken') || '');
    if (refreshToken || value(input, 'grant_type') === 'refresh_token') {
      const parsed = parseToken('guest_refresh', refreshToken);
      if (!parsed) return invalidToken(res, 'refresh');
      return sendJson(res, 200, tokenResponse(issue(accountFor(parsed.openId)), { refreshed: true }));
    }
    return sendJson(res, 200, tokenResponse(issue(accountFor(newOpenId(input))), { granted: true }));
  }

  // Session check on every app start (com/beetalk/sdk/g$a.smali): must return platform + the SAME open_id.
  if (path === '/oauth/token/inspect') {
    const suppliedToken = bearer(req, input);
    if (isLegacyAccessToken(suppliedToken)) {
      return sendJson(res, 200, { code: 0, err_code: 0, errCode: 0, success: true, legacy: true, mock: true });
    }
    const session = sessionFromRequest(req, input);
    if (!session) return invalidToken(res, 'access');
    const { accessToken, ...rest } = tokenResponse(session, { inspected: true });
    return sendJson(res, 200, rest);
  }
  if (path === '/oauth/user/info/get') {
    const session = sessionFromRequest(req, input);
    if (!session) return invalidToken(res, 'access');
    const openId = session.account.open_id;
    return sendJson(res, 200, { code: 0, err_code: 0, errCode: 0, success: true, open_id: openId, openID: openId, nickname: 'Guest' + openId.slice(-4), user_name: 'Guest' + openId.slice(-4), platform: 4, region: 'BR', country: 'BR', mock: true, service: SERVICE });
  }

  if (path === '/oauth/logout') return sendJson(res, 200, { code: 0, err_code: 0, errCode: 0, success: true, message: 'Logged out', mock: true });

  // MSDK app config (com/beetalk/sdk/t/c$a.smali reads error / client_log)
  if (path === '/app/info/get') {
    return sendJson(res, 200, { code: 0, err_code: 0, success: true, app_id: String(value(input, 'app_id') || ''), client_log: false, mock: true });
  }
  if (path === '/app/feedback') return sendJson(res, 200, { code: 0, success: true, mock: true });
  if (path === '/options/get') return sendJson(res, 200, { code: 0, errCode: 0, success: true, data: {}, mock: true });
  if (path === '/channel/check') return sendJson(res, 200, { code: 0, errCode: 0, success: true, channels: [], mock: true });
  if (path === '/api/device/register') return sendJson(res, 200, { code: 0, errCode: 0, success: true, result: 'ok', mock: true });
  if (path === '/tcp/status') return sendJson(res, 200, { ok: true, region: `${PUBLIC_TCP_HOST}:${TCP_REGION_PORT}`, lobby: `${PUBLIC_TCP_HOST}:${TCP_LOBBY_PORT}`, connection_address: CONNECTION_ADDRESS, mock: true });

  // Rotas protobuf do fluxo online (módulo majorlogin-proto.js).
  if (req.method === 'POST' && path === '/GenerateNickname') {
    const a = protoAccount(req, input);
    const nickname = 'Guest' + Math.floor(1000 + Math.random() * 9000);
    nicknames.set(a.accountId, nickname);
    return sendProto(res, buildGenerateNickname({ nickname }));
  }
  if (req.method === 'POST' && path === '/MajorRegister') {
    const a = protoAccount(req, input);
    const nickname = nicknames.get(a.accountId) || 'Guest' + String(a.accountId).slice(-4);
    nicknames.set(a.accountId, nickname);
    return sendProto(res, buildMajorRegister({ accountId: a.accountId, nickname }));
  }
  if (req.method === 'POST' && path === '/MajorLogin') {
    const a = protoAccount(req, input);
    return sendProto(res, buildMajorLogin({ accountId: a.accountId, token: a.token, ttl: TOKEN_TTL_SECONDS, serverUrl: `${PUBLIC_BASE_URL.replace(/\/$/, '')}/` }));
  }

  return sendJson(res, 404, { code: 404, err_code: 404, errCode: 404, success: false, message: 'Endpoint not implemented by guest test server', path, mock: true });
}

const binaryLog = [];
const DEBUG_KEY = process.env.DEBUG_KEY || 'b27fa2e22d412fe5';

const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks);
    const route = new URL(req.url || '/', 'http://x').pathname;
    // Guarda os bytes originais das rotas binárias do jogo.
    if (req.method === 'POST' && /^\/(Major\w*|GenerateNickname)$/.test(route)) {
      binaryLog.push({ at: new Date().toISOString(), path: route, length: raw.length, base64: raw.toString('base64'), headers: { ...req.headers, authorization: req.headers.authorization ? '<oculto>' : undefined } });
      if (binaryLog.length > 20) binaryLog.shift();
    }
    if (route === '/debug/bin') {
      const ok = new URL(req.url, 'http://x').searchParams.get('k') === DEBUG_KEY;
      return sendJson(res, ok ? 200 : 404, ok ? binaryLog : {});
    }
    handle(req, res, raw.toString('utf8'));
  } catch (error) {
    sendJson(res, 500, { code: 500, errCode: 500, success: false, message: error.message, mock: true });
  }
});

// TCP mock for the binary regional/lobby service used after Tap to Begin.
// Frame format from the APK: uint32 little-endian body length, command byte, payload bytes.
const tcpStats = { region_connections: 0, lobby_connections: 0, packets: 0 };

function tcpFrame(command, payload = Buffer.alloc(0)) {
  const body = Buffer.concat([Buffer.from([command & 0xff]), payload]);
  const out = Buffer.alloc(4 + body.length);
  out.writeUInt32LE(body.length, 0);
  body.copy(out, 4);
  return out;
}

function protobufString(field, text) {
  const value = Buffer.from(String(text), 'utf8');
  if (value.length >= 128) throw new Error('connection address too long for test protobuf');
  return Buffer.concat([Buffer.from([(field << 3) | 2, value.length]), value]);
}

function tcpFrames(socket, label, onPacket) {
  let buffer = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    // Render/ShardCloud may probe exposed TCP ports with an HTTP health check.
    // "HEAD" is 0x44414548 when misread as a little-endian frame length; do not
    // report it as a game-protocol error.
    if (buffer.length >= 4 && (buffer.subarray(0, 5).toString('ascii').startsWith('HEAD ') || buffer.subarray(0, 4).toString('ascii') === 'GET ' || buffer.subarray(0, 5).toString('ascii').startsWith('POST '))) {
      const method = buffer.subarray(0, 5).toString('ascii').startsWith('HEAD ') ? 'HEAD' : 'GET';
      socket.write(`HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      console.log(`[tcp] ${label} HTTP ${method} probe acknowledged`);
      socket.end();
      return;
    }
    while (buffer.length >= 5) {
      const size = buffer.readUInt32LE(0);
      if (size < 1 || size > 1024 * 1024) {
        console.log(`[tcp] ${label} invalid frame size=${size}`);
        socket.destroy();
        return;
      }
      if (buffer.length < size + 4) return;
      const command = buffer[4];
      const payload = buffer.subarray(5, size + 4);
      buffer = buffer.subarray(size + 4);
      tcpStats.packets += 1;
      console.log(`[tcp] ${label} command=${command} payload_len=${payload.length}`);
      onPacket(command, payload);
    }
  });
}

const regionServer = net.createServer((socket) => {
  tcpStats.region_connections += 1;
  const label = `region ${socket.remoteAddress}:${socket.remotePort}`;
  console.log(`[tcp] connected ${label}`);
  socket.setNoDelay(true);
  tcpFrames(socket, label, (command) => {
    // REGION_REQUEST = 5; REGION_RESPONSE = 20; field 1 is host:port.
    if (command === 5) {
      socket.write(tcpFrame(20, protobufString(1, CONNECTION_ADDRESS)));
      console.log(`[tcp] ${label} -> REGION_RESPONSE ${CONNECTION_ADDRESS}`);
    }
  });
  socket.on('close', () => console.log(`[tcp] closed ${label}`));
  socket.on('error', (error) => console.log(`[tcp] ${label} error=${error.code || error.message}`));
});

const lobbyServer = net.createServer((socket) => {
  tcpStats.lobby_connections += 1;
  const label = `lobby ${socket.remoteAddress}:${socket.remotePort}`;
  console.log(`[tcp] connected ${label}`);
  socket.setNoDelay(true);
  tcpFrames(socket, label, (command) => {
    // Capture the first handshake without fabricating an invalid response.
    if (command === 1 || command === 2 || command === 3 || command === 5) {
      console.log(`[tcp] ${label} handshake command=${command} captured`);
    }
  });
  socket.on('close', () => console.log(`[tcp] closed ${label}`));
  socket.on('error', (error) => console.log(`[tcp] ${label} error=${error.code || error.message}`));
});

server.listen(PORT, HOST, () => {
  console.log(`REA guest test server listening on http://${HOST}:${PORT} (stateless tokens)`);
  console.log('Routes: /oauth/guest/register, /oauth/guest/token/grant, /game/guest/bind, /oauth/token (refresh), /oauth/token/inspect, /oauth/token/refresh, /oauth/user/info/get, /oauth/logout, /app/info/get, /health, /debug');
});

regionServer.listen(TCP_REGION_PORT, HOST, () => {
  console.log(`[tcp] regional listener on ${HOST}:${TCP_REGION_PORT} -> ${CONNECTION_ADDRESS}`);
});

lobbyServer.listen(TCP_LOBBY_PORT, HOST, () => {
  console.log(`[tcp] lobby listener on ${HOST}:${TCP_LOBBY_PORT}`);
});

// WebSocket bridge for platforms that expose only HTTP. The payload of each
// binary WebSocket message is the original game TCP frame, unchanged.
function wsFrame(payload) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  if (data.length < 126) return Buffer.concat([Buffer.from([0x82, data.length]), data]);
  if (data.length < 65536) {
    const h = Buffer.alloc(4); h[0] = 0x82; h[1] = 126; h.writeUInt16BE(data.length, 2);
    return Buffer.concat([h, data]);
  }
  const h = Buffer.alloc(10); h[0] = 0x82; h[1] = 127; h.writeBigUInt64BE(BigInt(data.length), 2);
  return Buffer.concat([h, data]);
}

function websocketUpgrade(req, socket) {
  const requestPath = new URL(req.url || '/', 'http://localhost').pathname;
  console.log(`[ws] upgrade attempt method=${req.method || 'GET'} path=${requestPath} host=${req.headers.host || ''} key=${req.headers['sec-websocket-key'] ? 'yes' : 'no'}`);
  const key = String(req.headers['sec-websocket-key'] || '');
  if (!key) {
    console.log(`[ws] upgrade rejected path=${requestPath} reason=missing-sec-websocket-key`);
    return socket.destroy();
  }
  const accept = crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  const isRegion = requestPath.includes('region');
  const label = `ws-${isRegion ? 'region' : 'lobby'} ${socket.remoteAddress}:${socket.remotePort}`;
  if (isRegion) tcpStats.region_connections += 1; else tcpStats.lobby_connections += 1;
  console.log(`[ws] connected ${label}`);
  let lobbyValidated = false;
  let lobbyFirstFrame = true;
  // Alguns clientes Unity aguardam a configuração regional assim que o
  // WebSocket abre e não enviam o REGION_REQUEST até receberem esse pacote.
  // Enviar a resposta válida imediatamente mantém compatibilidade com esse
  // fluxo; o comando 5 abaixo continua sendo aceito sem alterar o protocolo.
  if (isRegion) {
    const response = tcpFrame(20, protobufString(1, PUBLIC_LOBBY_ADDRESS));
    socket.write(wsFrame(response));
    console.log(`[ws] ${label} -> REGION_RESPONSE (proactive) ${PUBLIC_LOBBY_ADDRESS}`);
  }
  let buffer = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 2) {
      const fin = (buffer[0] & 0x80) !== 0;
      const opcode = buffer[0] & 0x0f;
      const masked = (buffer[1] & 0x80) !== 0;
      let length = buffer[1] & 0x7f; let offset = 2;
      if (!fin) return socket.destroy();
      if (length === 126) { if (buffer.length < 4) return; length = buffer.readUInt16BE(2); offset = 4; }
      else if (length === 127) { if (buffer.length < 10) return; length = Number(buffer.readBigUInt64BE(2)); offset = 10; }
      if (masked) { if (buffer.length < offset + 4) return; offset += 4; }
      if (buffer.length < offset + length) return;
      let payload = buffer.subarray(offset, offset + length);
      if (masked) { const mask = buffer.subarray(offset - 4, offset); payload = Buffer.from(payload); for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3]; }
      buffer = buffer.subarray(offset + length);
      if (opcode === 8) return socket.end();
      if (opcode === 9) { socket.write(Buffer.from([0x8a, payload.length, ...payload])); continue; }
      if (opcode !== 2) continue;
      tcpStats.packets += 1;
      const packet = describeTcpFrame(payload);
      console.log(`[ws] ${label} command=${packet.command ?? 'invalid'} payload_len=${packet.payload?.length ?? 0}`);
      if (isRegion && packet.command === 5) {
        const response = tcpFrame(20, protobufString(1, PUBLIC_LOBBY_ADDRESS));
        socket.write(wsFrame(response));
        console.log(`[ws] ${label} -> REGION_RESPONSE ${PUBLIC_LOBBY_ADDRESS}`);
      }
      if (!isRegion && lobbyFirstFrame) {
        lobbyFirstFrame = false;
        // The original client protocol starts the lobby session with
        // AUTH_REQUEST (command 1), including the protobuf payload generated
        // by l/e.b(). Do not call this a lobby connection on HTTP upgrade
        // alone: the binary application frame must arrive first.
        if (packet.command === 1 && packet.payload && packet.payload.length > 0) {
          lobbyValidated = true;
          console.log(`[ws] LOBBY_CONNECTED path=${requestPath} remote=${socket.remoteAddress}:${socket.remotePort} command=AUTH_REQUEST payload_len=${packet.payload.length}`);
        } else {
          console.log(`[ws] LOBBY_REJECTED path=${requestPath} reason=expected_AUTH_REQUEST command=${packet.command ?? 'invalid'} payload_len=${packet.payload?.length ?? 0}`);
          socket.end();
        }
      }
    }
  });
  socket.on('close', () => console.log(`[ws] closed ${label} validated=${lobbyValidated}`));
  socket.on('error', (error) => console.log(`[ws] ${label} error=${error.code || error.message}`));
}

function describeTcpFrame(data) {
  if (!Buffer.isBuffer(data) || data.length < 5) return {};
  const size = data.readUInt32LE(0);
  if (size < 1 || size + 4 > data.length) return {};
  return { command: data[4], payload: data.subarray(5, size + 4) };
}

server.on('upgrade', websocketUpgrade);

function close() {
  regionServer.close();
  lobbyServer.close();
  server.close(() => process.exit(0));
}
process.on('SIGTERM', close);
process.on('SIGINT', close);
