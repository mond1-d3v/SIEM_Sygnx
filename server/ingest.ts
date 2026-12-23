// Collecte sans agent Sygnx :
//  - récepteurs syslog (UDP, TCP, TCP + TLS ; RFC 3164 et RFC 5424) pour pare-feu, commutateurs, routeurs, NAS, serveurs rsyslog ;
//  - point d'entrée compatible Elasticsearch « _bulk » pour Filebeat et Winlogbeat (sortie output.elasticsearch).
// Sécurité : seules les sources déclarées dans la console sont acceptées (adresse IP / réseau pour syslog,
// clé d'API par source pour les Beats, empreinte SHA-256 en base). Débit limité par source, tout est borné.
import { createSocket, type Socket as UdpSocket } from 'node:dgram';
import { createServer as createTcp, type Server as TcpServer, type Socket } from 'node:net';
import { createServer as createTls } from 'node:tls';
import { BlockList, isIP } from 'node:net';
import { gunzipSync } from 'node:zlib';
import { randomBytes } from 'node:crypto';
import { db, getSetting, setSetting } from './db.ts';
import { HttpError, readJson, route, send, str, type Ctx } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { allow, safeEqual, sha256 } from './security.ts';
import { type Level } from './rules.ts';
import { insertEvents } from './events.ts';
import { requireTransport } from './agents.ts';
import { tlsMaterial, tlsEvents } from './tls.ts';

db.exec(`CREATE TABLE IF NOT EXISTS log_sources (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('syslog', 'beats')), name TEXT NOT NULL, device TEXT NOT NULL DEFAULT 'autre',
  match TEXT, key_hash TEXT, enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  last_seen INTEGER, received INTEGER NOT NULL DEFAULT 0, dropped INTEGER NOT NULL DEFAULT 0, last_host TEXT
)`);

export const DEVICES: Record<string, string> = {
  pfsense: 'pfSense / OPNsense', fortigate: 'Fortinet FortiGate', cisco: 'Cisco (IOS, ASA, Meraki)', mikrotik: 'MikroTik RouterOS', unifi: 'Ubiquiti UniFi',
  stormshield: 'Stormshield', paloalto: 'Palo Alto', linux: 'Serveur Linux (rsyslog / syslog-ng)', esxi: 'VMware ESXi', nas: 'NAS (Synology, QNAP, TrueNAS)',
  windows: 'Windows (Winlogbeat)', filebeat: 'Serveur (Filebeat)', autre: 'Autre équipement',
};

interface Src { id: string; kind: 'syslog' | 'beats'; name: string; device: string; match: string | null; key_hash: string | null; enabled: number; created_by: string; created_at: number; last_seen: number | null; received: number; dropped: number; last_host: string | null }

// ---------------------------------------------------------------- Sources déclarées (cache rafraîchi à chaque modification)
let syslogSources: { src: Src; list: BlockList }[] = [];
function reloadSources() {
  const rows = db.prepare("SELECT * FROM log_sources WHERE kind = 'syslog' AND enabled = 1").all() as unknown as Src[];
  syslogSources = rows.map(src => {
    const list = new BlockList();
    for (const part of (src.match ?? '').split(/[\s,]+/).filter(Boolean)) {
      const [ip, bits] = part.split('/'); const fam = isIP(ip) === 6 ? 'ipv6' : 'ipv4';
      try { if (bits) list.addSubnet(ip, Number(bits), fam); else list.addAddress(ip, fam); } catch { /* entrée invalide ignorée (validée à l'enregistrement) */ }
    }
    return { src, list };
  });
}
reloadSources();
const sourceForIp = (ip: string) => {
  const a = ip.replace(/^::ffff:/, ''); const fam = isIP(a) === 6 ? 'ipv6' : 'ipv4';
  return syslogSources.find(s => s.list.check(a, fam))?.src;
};

/** Expéditeurs non déclarés (pour proposer « Ajouter cette source »), en mémoire uniquement. */
const unknown = new Map<string, { ip: string; proto: string; count: number; last: number; sample: string }>();
function noteUnknown(ip: string, proto: string, sample: string) {
  const k = ip; const u = unknown.get(k);
  if (u) { u.count++; u.last = Date.now(); return; }
  if (unknown.size >= 50) { const oldest = [...unknown.values()].sort((a, b) => a.last - b.last)[0]; unknown.delete(oldest.ip); }
  unknown.set(k, { ip, proto, count: 1, last: Date.now(), sample: sample.slice(0, 160) });
}

// ---------------------------------------------------------------- File d'écriture (insertion groupée, bornée)
interface Ev { src: Src; host: string; ts: number; source: string; level: Level; msg: string; fields: Record<string, string> }
const queue: Ev[] = [];
const MAX_QUEUE = 50_000;
const counters = new Map<string, { received: number; dropped: number; last: number; host: string }>();
function enqueue(e: Ev) {
  const c = counters.get(e.src.id) ?? { received: 0, dropped: 0, last: 0, host: '' };
  counters.set(e.src.id, c);
  // 1 000 messages / s par source au maximum (au-delà : comptés comme perdus, la console l'affiche).
  if (queue.length >= MAX_QUEUE || !allow('ingest:' + e.src.id, 1000, 1000)) { c.dropped++; return; }
  c.received++; c.last = Date.now(); c.host = e.host;
  queue.push(e);
}
function flush() {
  if (!queue.length && !counters.size) return;
  const batch = queue.splice(0, 5000);
  db.exec('BEGIN IMMEDIATE');
  try {
    insertEvents(batch.map(({ host, ts, source, level, msg, fields }) => ({ host, ts, source, level, msg, fields })));
    const up = db.prepare('UPDATE log_sources SET received = received + ?, dropped = dropped + ?, last_seen = MAX(COALESCE(last_seen, 0), ?), last_host = ? WHERE id = ?');
    for (const [id, c] of counters) up.run(c.received, c.dropped, c.last, c.host.slice(0, 120) || null, id);
    counters.clear();
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); console.error('ingestion :', (e as Error).message); }
}
setInterval(flush, 1000).unref();

// ---------------------------------------------------------------- Analyse syslog (RFC 5424 puis RFC 3164, tolérante)
const CTRL = new RegExp(`[${String.fromCharCode(0)}-${String.fromCharCode(8)}${String.fromCharCode(11)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]`, 'g');
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const sevLevel = (sev: number): Level => (sev <= 2 ? 'critical' : sev === 3 ? 'error' : sev === 4 ? 'warning' : sev === 7 ? 'debug' : 'info');
const clampTs = (t: number, now: number) => (Number.isFinite(t) && t > now - 30 * 86_400_000 && t < now + 300_000 ? t : now);

export interface Parsed { ts: number; host: string; app: string; level: Level; msg: string; fields: Record<string, string> }
export function parseSyslog(raw: string, now = Date.now()): Parsed {
  let line = raw.replace(CTRL, ' ').replace(/\s+$/, '').slice(0, 8192);
  let pri = 13; // user.notice par défaut
  const m = /^<(\d{1,3})>/.exec(line);
  if (m) { pri = Math.min(191, Number(m[1])); line = line.slice(m[0].length); }
  const fields: Record<string, string> = { facility: String(pri >> 3), severity: String(pri & 7) };
  let ts = now, host = '', app = 'syslog', msg = line;
  const r5424 = /^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$/s.exec(line);
  if (r5424) {
    const [, t, h, a, pid, msgid, , rest] = r5424;
    if (t !== '-') ts = Date.parse(t);
    if (h !== '-') host = h; if (a !== '-') app = a;
    if (pid !== '-') fields.pid = pid.slice(0, 16); if (msgid !== '-') fields.msgid = msgid.slice(0, 32);
    msg = rest.replace(/^﻿/, '');
  } else {
    const r3164 = /^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) (.*)$/s.exec(line);
    if (r3164) {
      const [, mon, d, hh, mm, ss, h, rest] = r3164;
      const dt = new Date(now); dt.setMonth(MONTHS.indexOf(mon), Number(d)); dt.setHours(Number(hh), Number(mm), Number(ss), 0);
      if (dt.getTime() > now + 86_400_000) dt.setFullYear(dt.getFullYear() - 1); // message de décembre reçu en janvier
      ts = dt.getTime(); host = h; msg = rest;
    } else {
      const iso = /^(\d{4}-\d{2}-\d{2}T\S+) (\S+) (.*)$/s.exec(line); // rsyslog « RSYSLOG_ForwardFormat » sans version
      if (iso) { ts = Date.parse(iso[1]); host = iso[2]; msg = iso[3]; }
    }
    const tag = /^([A-Za-z0-9_./-]{1,48})(?:\[(\d{1,10})\])?: ?(.*)$/s.exec(msg);
    if (tag) { app = tag[1]; if (tag[2]) fields.pid = tag[2]; msg = tag[3]; }
    else if (host && /^[A-Za-z0-9_./-]{1,48}(\[\d+\])?:$/.test(host)) { app = host.replace(/(\[\d+\])?:$/, ''); host = ''; } // « Mmm dd hh:mm:ss tag: msg » sans hôte
  }
  // Journaux « clé=valeur » (FortiGate, Stormshield, Palo Alto…) : champs utiles extraits.
  if (/\b(devname|srcip|dstip|action|logid)=/.test(msg)) {
    for (const kv of msg.matchAll(/\b([a-z_]{2,24})=("([^"]{0,200})"|\S{1,200})/g)) {
      const k = kv[1]; if (['srcip', 'dstip', 'srcport', 'dstport', 'action', 'devname', 'type', 'subtype', 'level', 'user', 'policyid', 'service', 'logid', 'msg'].includes(k)) fields[k === 'srcip' ? 'src_ip' : k === 'dstip' ? 'dst_ip' : k] = kv[3] ?? kv[2];
    }
    if (fields.type) app = (fields.devname ? 'fortigate' : app === 'syslog' ? fields.type : app);
  }
  let level = sevLevel(pri & 7);
  if (fields.level && /^(alert|critical|emergency)$/i.test(fields.level)) level = 'critical';
  return { ts: clampTs(ts, now), host: host.slice(0, 120), app: app.replace(/\[.*$/, '').slice(0, 40) || 'syslog', level, msg: msg.trim().slice(0, 2000) || '(message vide)', fields };
}

function receive(raw: string, ip: string, proto: string) {
  const src = sourceForIp(ip);
  if (!src) { noteUnknown(ip.replace(/^::ffff:/, ''), proto, raw); return; }
  const p = parseSyslog(raw);
  if (p.host) p.fields.host_reported = p.host;
  p.fields.collector = proto;
  // L'hôte affiché est le nom déclaré de la source : un équipement ne peut pas se faire passer pour un autre.
  enqueue({ src, host: src.name, ts: p.ts, source: p.app, level: p.level, msg: p.msg, fields: p.fields });
}

/** Découpe d'un flux TCP : comptage d'octets (RFC 6587 « 123 <PRI>… ») ou une ligne par message. */
function streamHandler(sock: Socket, proto: string) {
  const ip = sock.remoteAddress ?? '';
  if (!sourceForIp(ip)) { noteUnknown(ip.replace(/^::ffff:/, ''), proto, '(connexion refusée : source non déclarée)'); sock.destroy(); return; }
  let buf = Buffer.alloc(0);
  sock.setTimeout(10 * 60_000, () => sock.destroy());
  sock.on('data', (d: Buffer) => {
    buf = Buffer.concat([buf, d]);
    if (buf.length > 1024 * 1024) { sock.destroy(); return; }
    for (;;) {
      const sp = buf.indexOf(0x20);
      const octet = sp > 0 && sp < 8 && /^\d+$/.test(buf.subarray(0, sp).toString()) ? Number(buf.subarray(0, sp).toString()) : -1;
      if (octet > 0) {
        if (octet > 64 * 1024) { sock.destroy(); return; }
        if (buf.length < sp + 1 + octet) break;
        receive(buf.subarray(sp + 1, sp + 1 + octet).toString('utf8'), ip, proto);
        buf = buf.subarray(sp + 1 + octet);
        continue;
      }
      const nl = buf.indexOf(0x0a);
      if (nl < 0) break;
      const line = buf.subarray(0, nl).toString('utf8');
      buf = buf.subarray(nl + 1);
      if (line.trim()) receive(line, ip, proto);
    }
  });
  sock.on('error', () => undefined);
}

// ---------------------------------------------------------------- Écouteurs (démarrés et arrêtés selon le réglage)
interface ListenCfg { udp: number; tcp: number; tls: number; bind: string }
// Valeurs initiales : désactivé, sauf si SYGNX_SYSLOG_UDP / _TCP / _TLS sont fournis (image Docker : 5514 / 5514 / 6514).
const envPort = (v: string | undefined) => { const n = Number(v); return Number.isInteger(n) && n > 0 && n < 65536 ? n : 0; };
const DEFAULT_CFG: ListenCfg = { udp: envPort(process.env.SYGNX_SYSLOG_UDP), tcp: envPort(process.env.SYGNX_SYSLOG_TCP), tls: envPort(process.env.SYGNX_SYSLOG_TLS), bind: '0.0.0.0' };
const readCfg = (): ListenCfg => { try { return { ...DEFAULT_CFG, ...JSON.parse(getSetting('syslog.listen') ?? '{}') as Partial<ListenCfg> }; } catch { return DEFAULT_CFG; } };
const state: Record<'udp' | 'tcp' | 'tls', { port: number; ok: boolean; error?: string }> = { udp: { port: 0, ok: false }, tcp: { port: 0, ok: false }, tls: { port: 0, ok: false } };
let udp: UdpSocket | null = null, tcp: TcpServer | null = null, tls: TcpServer | null = null;

function closeAll() {
  udp?.close(); tcp?.close(); tls?.close(); udp = tcp = tls = null;
  for (const k of ['udp', 'tcp', 'tls'] as const) state[k] = { port: 0, ok: false };
}
const errText = (e: NodeJS.ErrnoException) => (e.code === 'EADDRINUSE' ? 'port déjà utilisé par un autre programme' : e.code === 'EACCES' ? 'droits insuffisants pour ce port (< 1024 : root ou CAP_NET_BIND_SERVICE)' : e.message);

export function startSyslog() {
  closeAll();
  const cfg = readCfg();
  if (cfg.udp) {
    state.udp = { port: cfg.udp, ok: false };
    const s = createSocket(isIP(cfg.bind) === 6 ? 'udp6' : 'udp4');
    s.on('message', (msg, rinfo) => receive(msg.toString('utf8'), rinfo.address, 'udp'));
    s.on('error', e => { state.udp = { port: cfg.udp, ok: false, error: errText(e) }; s.close(); });
    s.bind(cfg.udp, cfg.bind, () => { state.udp = { port: cfg.udp, ok: true }; });
    udp = s;
  }
  if (cfg.tcp) {
    state.tcp = { port: cfg.tcp, ok: false };
    const s = createTcp(sock => streamHandler(sock, 'tcp'));
    s.maxConnections = 500;
    s.on('error', e => { state.tcp = { port: cfg.tcp, ok: false, error: errText(e) }; });
    s.listen(cfg.tcp, cfg.bind, () => { state.tcp = { port: cfg.tcp, ok: true }; });
    tcp = s;
  }
  if (cfg.tls) {
    const m = tlsMaterial();
    if (!m) state.tls = { port: cfg.tls, ok: false, error: 'aucun certificat : importez-en un dans Paramètres › Domaine & HTTPS' };
    else {
      state.tls = { port: cfg.tls, ok: false };
      const s = createTls({ cert: m.cert, key: m.key, minVersion: 'TLSv1.2' }, sock => streamHandler(sock as unknown as Socket, 'tls'));
      s.maxConnections = 500;
      s.on('error', e => { state.tls = { port: cfg.tls, ok: false, error: errText(e) }; });
      s.on('tlsClientError', () => undefined);
      s.listen(cfg.tls, cfg.bind, () => { state.tls = { port: cfg.tls, ok: true }; });
      tls = s;
    }
  }
}
tlsEvents.on('change', () => { if (readCfg().tls) startSyslog(); });

// ---------------------------------------------------------------- Filebeat / Winlogbeat (API compatible Elasticsearch)
function beatsAuth(c: Ctx): Src {
  const h = String(c.req.headers.authorization ?? '');
  let id = '', key = '';
  const m = /^(ApiKey|Basic) ([A-Za-z0-9+/=]{8,400})$/.exec(h);
  if (m) { const dec = Buffer.from(m[2], 'base64').toString('utf8'); const i = dec.indexOf(':'); if (i > 0) { id = dec.slice(0, i); key = dec.slice(i + 1); } }
  const src = id ? db.prepare("SELECT * FROM log_sources WHERE id = ? AND kind = 'beats'").get(id) as unknown as Src | undefined : undefined;
  if (!src || !src.key_hash || !safeEqual(sha256(key), src.key_hash)) {
    if (!allow('beats-fail:' + c.ip, 30, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    c.res.setHeader('WWW-Authenticate', 'ApiKey');
    throw new HttpError(401, 'cle_invalide');
  }
  if (!src.enabled) throw new HttpError(403, 'source_desactivee');
  return src;
}
async function readBody(c: Ctx, max: number): Promise<Buffer> {
  const chunks: Buffer[] = []; let size = 0;
  for await (const chunk of c.req) { size += (chunk as Buffer).length; if (size > max) throw new HttpError(413, 'trop_volumineux'); chunks.push(chunk as Buffer); }
  let body = Buffer.concat(chunks);
  if (/gzip/i.test(String(c.req.headers['content-encoding'] ?? ''))) {
    try { body = gunzipSync(body, { maxOutputLength: 64 * 1024 * 1024 }); } catch { throw new HttpError(400, 'gzip_invalide'); }
  }
  return body;
}
const o = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {});
const s = (v: unknown, n = 300) => (typeof v === 'string' ? v.slice(0, n) : typeof v === 'number' ? String(v) : undefined);
const CHANNEL: Record<string, string> = { security: 'windows-security', system: 'system', application: 'application', 'microsoft-windows-windows defender/operational': 'defender', 'microsoft-windows-sysmon/operational': 'sysmon', 'microsoft-windows-powershell/operational': 'powershell' };
const LEVEL_OF: Record<string, Level> = { critical: 'critical', emergency: 'critical', alert: 'critical', error: 'error', err: 'error', warning: 'warning', warn: 'warning', information: 'info', info: 'info', notice: 'info', debug: 'debug', verbose: 'debug' };

/** Document Beats (ECS) → événement Sygnx. */
export function fromBeat(doc: Record<string, unknown>, src: Src, now = Date.now()): Ev | null {
  const agent = o(doc.agent), host = o(doc.host), winlog = o(doc.winlog), event = o(doc.event), log = o(doc.log), proc = o(doc.process);
  const msg = s(doc.message, 2000) ?? s(event.original, 2000);
  if (!msg) return null;
  const fields: Record<string, string> = { collector: s(agent.type, 20) ?? 'beats' };
  if (agent.version) fields.beat_version = s(agent.version, 20)!;
  let source = '';
  if (Object.keys(winlog).length) {
    const ch = (s(winlog.channel, 80) ?? '').toLowerCase();
    source = CHANNEL[ch] ?? (ch.replace(/^microsoft-windows-/, '').replace(/\/operational$/, '').slice(0, 40) || 'windows');
    const id = s(winlog.event_id, 10) ?? s(event.code, 10); if (id) fields.event_id = id;
    const prov = s(winlog.provider_name, 80); if (prov) fields.provider = prov;
    const ed = o(winlog.event_data);
    const user = s(ed.TargetUserName, 80) ?? s(o(doc.user).name, 80); if (user) fields.user = user;
    const ip = s(ed.IpAddress, 64) ?? s(ed.SourceIp, 64) ?? s(o(doc.source).ip, 64); if (ip && ip !== '-') fields.src_ip = ip;
    const dst = s(ed.DestinationIp, 64); if (dst) fields.dst_ip = dst;
    // Données de l'événement sous leurs noms d'origine (Sysmon, Security…) : règles Sigma et recherche par champ.
    let kept = 0;
    for (const [k, v] of Object.entries(ed)) {
      if (kept >= 48 || !/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(k) || k in fields) continue;
      const val = s(v, k === 'ScriptBlockText' ? 4000 : 2000);
      if (val === undefined || val === '' || val === '-') continue;
      fields[k] = val; kept++;
    }
  } else {
    const sys = o(log.syslog);
    source = (s(proc.name, 40) ?? s(sys.appname, 40) ?? '').replace(/\[.*$/, '');
    if (!source) {
      // Ligne syslog brute lue dans un fichier (/var/log/auth.log…) : on en extrait le programme pour appliquer les règles.
      const p = parseSyslog(msg, now);
      if (p.app !== 'syslog') { source = p.app; if (p.fields.pid) fields.pid = p.fields.pid; return finish(p.msg, p.level); }
      source = (s(event.dataset, 40) ?? s(o(doc.input).type, 40) ?? 'filebeat');
    }
    const path = s(o(log.file).path, 200); if (path) fields.file = path;
    const pid = s(proc.pid, 10); if (pid) fields.pid = pid;
    const ip = s(o(doc.source).ip, 64); if (ip) fields.src_ip = ip;
    const user = s(o(doc.user).name, 80); if (user) fields.user = user;
  }
  const lv = (s(log.level, 20) ?? '').toLowerCase();
  return finish(msg, LEVEL_OF[lv] ?? (Array.isArray(event.type) && event.type.includes('error') ? 'error' : 'info'));
  function finish(m: string, level: Level): Ev {
    const hn = s(host.name, 120) ?? s(host.hostname, 120) ?? s(agent.hostname, 120) ?? s(agent.name, 120) ?? src.name;
    const t = Date.parse(s(doc['@timestamp'], 40) ?? '');
    return { src, host: hn, ts: clampTs(t, now), source, level, msg: m, fields };
  }
}

function esInfo(c: Ctx) {
  // Les Beats vérifient la version annoncée : on renvoie celle du Beat qui se connecte (compatibilité garantie).
  const ua = String(c.req.headers['user-agent'] ?? '');
  const v = /beat\/(\d+\.\d+\.\d+)/i.exec(ua)?.[1] ?? '8.17.0';
  send(c.res, 200, { name: 'sygnx', cluster_name: 'sygnx', cluster_uuid: 'sygnx-ingest', version: { number: v, build_flavor: 'default', lucene_version: '9.12.0', minimum_wire_compatibility_version: '7.17.0', minimum_index_compatibility_version: '7.0.0' }, tagline: 'Sygnx — point de collecte compatible Elasticsearch (bulk uniquement)' }, { 'X-Elastic-Product': 'Elasticsearch' });
}
async function bulk(c: Ctx) {
  requireTransport(c);
  const src = beatsAuth(c);
  if (!allow('beats:' + src.id, 120, 60_000)) throw new HttpError(429, 'trop_de_requetes');
  const body = (await readBody(c, 32 * 1024 * 1024)).toString('utf8');
  const lines = body.split('\n');
  const items: unknown[] = [];
  let errors = false;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i].trim(); if (!l) continue;
    let action: Record<string, unknown>;
    try { action = o(JSON.parse(l)); } catch { errors = true; items.push({ index: { status: 400, error: { type: 'parse_exception', reason: 'ligne d\'action invalide' } } }); continue; }
    const op = Object.keys(action)[0] ?? 'index';
    if (op === 'delete') { items.push({ delete: { status: 404, result: 'not_found' } }); continue; }
    const docLine = lines[++i] ?? '';
    let doc: Record<string, unknown>;
    try { doc = o(JSON.parse(docLine)); } catch { errors = true; items.push({ [op]: { status: 400, error: { type: 'mapper_parsing_exception', reason: 'document JSON invalide' } } }); continue; }
    const ev = fromBeat(doc, src);
    if (ev) enqueue(ev);
    items.push({ [op]: { _index: s(o(action[op])._index, 120) ?? 'sygnx', _id: randomBytes(8).toString('hex'), status: 201, result: 'created', _version: 1 } });
  }
  send(c.res, 200, { took: 1, errors, items }, { 'X-Elastic-Product': 'Elasticsearch' });
}

// ---------------------------------------------------------------- Routes
const out = (r: Src) => ({ id: r.id, kind: r.kind, name: r.name, device: r.device, deviceLabel: DEVICES[r.device] ?? r.device, match: r.match, enabled: !!r.enabled, createdBy: r.created_by, createdAt: r.created_at, lastSeen: r.last_seen, received: r.received, dropped: r.dropped, lastHost: r.last_host });
function validMatch(v: string): string {
  const parts = v.split(/[\s,]+/).filter(Boolean);
  if (!parts.length || parts.length > 20) throw new HttpError(400, 'champ_invalide', 'adresse');
  for (const p of parts) {
    const [ip, bits] = p.split('/'); const fam = isIP(ip);
    if (!fam || (bits !== undefined && !(/^\d{1,3}$/.test(bits) && Number(bits) >= (fam === 4 ? 8 : 32) && Number(bits) <= (fam === 4 ? 32 : 128)))) throw new HttpError(400, 'adresse_invalide', p);
  }
  return parts.join(', ');
}

export function registerIngestRoutes() {
  // Point d'entrée des Beats : output.elasticsearch.hosts = ["https://console:port"] + path: "/api/ingest/elastic".
  for (const p of ['/api/ingest/elastic', '/api/ingest/elastic/']) route('GET', p, c => { requireTransport(c); beatsAuth(c); esInfo(c); });
  route('GET', '/api/ingest/elastic/_license', c => { beatsAuth(c); send(c.res, 200, { license: { status: 'active', type: 'basic' } }, { 'X-Elastic-Product': 'Elasticsearch' }); });
  route('POST', '/api/ingest/elastic/_bulk', bulk);
  route('POST', '/api/ingest/elastic/:index/_bulk', bulk);

  route('GET', '/api/ingest', c => {
    requireUser(c, 'agents.manage');
    flush();
    const cfg = readCfg();
    return {
      sources: (db.prepare('SELECT * FROM log_sources ORDER BY kind, name').all() as unknown as Src[]).map(out),
      listen: { ...cfg, state }, unknown: [...unknown.values()].sort((a, b) => b.last - a.last),
      devices: DEVICES, hasCert: !!tlsMaterial(),
    };
  });

  route('POST', '/api/ingest/listen', async c => {
    const s2 = requireUser(c, 'admin');
    const b = await readJson(c, 1024);
    const port = (v: unknown) => { const n = Number(v ?? 0); if (!Number.isInteger(n) || n < 0 || n > 65535) throw new HttpError(400, 'champ_invalide', 'port'); return n; };
    const cfg: ListenCfg = { udp: port(b.udp), tcp: port(b.tcp), tls: port(b.tls), bind: typeof b.bind === 'string' && isIP(b.bind) ? b.bind : readCfg().bind };
    if (cfg.tcp && cfg.tcp === cfg.tls) throw new HttpError(400, 'ports_identiques');
    const before = readCfg();
    setSetting('syslog.listen', JSON.stringify(cfg));
    startSyslog();
    await new Promise(r => setTimeout(r, 300)); // laisse aux écouteurs le temps de s'ouvrir (ou d'échouer)
    const lbl = (x: ListenCfg) => `UDP ${x.udp || 'off'} · TCP ${x.tcp || 'off'} · TLS ${x.tls || 'off'} · écoute ${x.bind}`;
    audit({ login: s2.user.login, ip: c.ip, category: 'config', action: 'Récepteurs syslog modifiés', changes: [`${lbl(before)} → ${lbl(cfg)}`], result: Object.values(state).some(x => x.error) ? 'failed' : 'success' });
    return { listen: { ...cfg, state } };
  });

  route('POST', '/api/ingest/sources', async c => {
    const s2 = requireUser(c, 'agents.manage');
    const b = await readJson(c, 4096);
    const kind = b.kind === 'beats' ? 'beats' : b.kind === 'syslog' ? 'syslog' : null;
    if (!kind) throw new HttpError(400, 'champ_invalide', 'kind');
    const name = str(b.name, 'name', 2, 80);
    const device = typeof b.device === 'string' && b.device in DEVICES ? b.device : 'autre';
    if ((db.prepare('SELECT COUNT(*) AS n FROM log_sources').get() as { n: number }).n >= 500) throw new HttpError(400, 'trop_de_sources');
    const id = (kind === 'beats' ? 'bt_' : 'sl_') + randomBytes(6).toString('hex');
    let key: string | null = null, match: string | null = null;
    if (kind === 'syslog') match = validMatch(str(b.match, 'match', 3, 600));
    else key = randomBytes(24).toString('base64url');
    db.prepare('INSERT INTO log_sources (id, kind, name, device, match, key_hash, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, kind, name, device, match, key ? sha256(key) : null, s2.user.login, Date.now());
    reloadSources();
    if (match) for (const ip of match.split(', ')) unknown.delete(ip);
    audit({ login: s2.user.login, ip: c.ip, category: 'integration', action: `Source de journaux ajoutée (${kind === 'beats' ? 'Filebeat / Winlogbeat' : 'syslog'}) : ${name}`, target: match ?? id, changes: [`Type : ${DEVICES[device]}`], result: 'success' });
    // La clé n'est montrée qu'une fois : seule son empreinte est conservée.
    return { source: out(db.prepare('SELECT * FROM log_sources WHERE id = ?').get(id) as unknown as Src), apiKey: key ? `${id}:${key}` : null };
  });

  route('POST', '/api/ingest/sources/:id/toggle', c => {
    const s2 = requireUser(c, 'agents.manage');
    const r = db.prepare('SELECT * FROM log_sources WHERE id = ?').get(c.params.id) as unknown as Src | undefined;
    if (!r) throw new HttpError(404, 'introuvable');
    db.prepare('UPDATE log_sources SET enabled = ? WHERE id = ?').run(r.enabled ? 0 : 1, r.id);
    reloadSources();
    audit({ login: s2.user.login, ip: c.ip, category: 'integration', action: `Source de journaux ${r.enabled ? 'suspendue' : 'réactivée'} : ${r.name}`, target: r.match ?? r.id, result: 'success' });
    return out(db.prepare('SELECT * FROM log_sources WHERE id = ?').get(r.id) as unknown as Src);
  });

  route('POST', '/api/ingest/sources/:id/delete', c => {
    const s2 = requireUser(c, 'agents.manage');
    const r = db.prepare('SELECT * FROM log_sources WHERE id = ?').get(c.params.id) as unknown as Src | undefined;
    if (!r) throw new HttpError(404, 'introuvable');
    db.prepare('DELETE FROM log_sources WHERE id = ?').run(r.id);
    reloadSources();
    audit({ login: s2.user.login, ip: c.ip, category: 'integration', action: `Source de journaux supprimée : ${r.name}`, target: r.match ?? r.id, changes: [`${r.received} message(s) reçus au total`], result: 'success' });
    return { ok: true };
  });
}
