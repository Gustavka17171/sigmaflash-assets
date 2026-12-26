#!/usr/bin/env node
/**
 * Protobuf mínimo do fluxo online do SIGMAX:
 *   POST /MajorLogin       -> proto.MajorLoginRes
 *   POST /MajorRegister    -> proto.MajorRegisterRes
 *   POST /GenerateNickname -> proto.CSGenerateNicknameRes
 *
 * Não usa pacote externo. O transporte HTTP/WebSocket fica separado deste módulo.
 */

import crypto from 'node:crypto';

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

export function buildMajorLogin({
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

export function buildMajorRegister({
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

export function buildGenerateNickname({ nickname = `Guest${Date.now().toString().slice(-4)}` } = {}) {
  // proto.CSGenerateNicknameRes: nickname = field 1.
  return fieldString(1, nickname);
}

export function parseMessage(buffer) {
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

export function readMajorLogin(buffer) {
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

export function readNickname(buffer) {
  const field = parseMessage(buffer).find((item) => item.field === 1);
  return field?.value || '';
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const login = buildMajorLogin();
  const register = buildMajorRegister();
  const nickname = buildGenerateNickname({ nickname: 'Guest0001' });
  console.log(JSON.stringify({
    majorLogin: { bytes: login.length, hex: login.toString('hex'), decoded: readMajorLogin(login) },
    majorRegister: { bytes: register.length, hex: register.toString('hex'), fields: parseMessage(register) },
    generateNickname: { bytes: nickname.length, hex: nickname.toString('hex'), nickname: readNickname(nickname) },
  }, null, 2));
}
