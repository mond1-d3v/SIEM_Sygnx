// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Client SMTP minimal sans dépendance : TLS implicite (465) ou STARTTLS (587), AUTH PLAIN / LOGIN, message
// multipart (texte + HTML) encodé en base64. Certificat du serveur toujours vérifié ; aucune authentification en clair.
import { connect as netConnect, type Socket } from 'node:net';
import { connect as tlsConnect, type TLSSocket } from 'node:tls';
import { randomBytes } from 'node:crypto';

export interface SmtpConfig { host: string; port: number; security: 'tls' | 'starttls' | 'none'; user?: string; pass?: string; from: string; fromName?: string; to: string[] }
export interface Mail { subject: string; html: string; text: string }
export const EMAIL_RE = /^[^\s@<>"(),;:\\[\]]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;

class Conn {
  private buf = '';
  private waiters: ((line: string) => void)[] = [];
  private lines: string[] = [];
  private err: Error | null = null;
  sock: Socket | TLSSocket;
  constructor(sock: Socket | TLSSocket) { this.sock = sock; this.attach(); }
  attach() {
    this.sock.setEncoding('utf8');
    this.sock.on('data', (d: string) => {
      this.buf += d;
      if (this.buf.length > 1_000_000) { this.fail(new Error('réponse SMTP trop longue')); return; }
      let i; while ((i = this.buf.indexOf('\n')) >= 0) { const l = this.buf.slice(0, i).replace(/\r$/, ''); this.buf = this.buf.slice(i + 1); const w = this.waiters.shift(); if (w) w(l); else this.lines.push(l); }
    });
    this.sock.on('error', e => this.fail(e));
    this.sock.on('close', () => this.fail(new Error('connexion fermée par le serveur SMTP')));
  }
  fail(e: Error) { if (this.err) return; this.err = e; for (const w of this.waiters.splice(0)) w('\u0000' + e.message); }
  line(): Promise<string> {
    const l = this.lines.shift(); if (l !== undefined) return Promise.resolve(l);
    if (this.err) return Promise.reject(this.err);
    return new Promise((res, rej) => this.waiters.push(x => (x.startsWith('\u0000') ? rej(new Error(x.slice(1))) : res(x))));
  }
  /** Lit une réponse complète (lignes « 250-… » puis « 250 … ») et vérifie le code attendu. */
  async reply(expect: number[]): Promise<string[]> {
    const out: string[] = [];
    for (;;) { const l = await this.line(); out.push(l); if (!/^\d{3}-/.test(l)) break; }
    const code = Number(out[out.length - 1].slice(0, 3));
    if (!expect.includes(code)) throw new Error(`serveur SMTP : ${out[out.length - 1].slice(0, 200)}`);
    return out;
  }
  write(s: string) { this.sock.write(s + '\r\n'); }
  async cmd(s: string, expect: number[]) { this.write(s); return this.reply(expect); }
}

const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');
const wrap76 = (s: string) => s.replace(/.{1,76}/g, '$&\r\n');
const encHeader = (s: string) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${b64(s)}?=`);

export function buildMessage(cfg: SmtpConfig, m: Mail, heloHost: string): string {
  const boundary = 'sygnx-' + randomBytes(12).toString('hex');
  const from = cfg.fromName ? `${encHeader(cfg.fromName.replace(/["\r\n]/g, ''))} <${cfg.from}>` : cfg.from;
  const headers = [
    `From: ${from}`, `To: ${cfg.to.join(', ')}`, `Subject: ${encHeader(m.subject.replace(/[\r\n]+/g, ' ').slice(0, 300))}`,
    `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`, `Message-ID: <${randomBytes(16).toString('hex')}@${heloHost}>`,
    'MIME-Version: 1.0', 'X-Mailer: Sygnx', 'Auto-Submitted: auto-generated', `Content-Type: multipart/alternative; boundary="${boundary}"`,
  ];
  const part = (type: string, body: string) => `--${boundary}\r\nContent-Type: ${type}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${wrap76(b64(body))}`;
  return `${headers.join('\r\n')}\r\n\r\n${part('text/plain', m.text)}${part('text/html', m.html)}--${boundary}--\r\n`;
}

export async function sendMail(cfg: SmtpConfig, m: Mail, heloHost = 'sygnx.local'): Promise<void> {
  if (!EMAIL_RE.test(cfg.from) || !cfg.to.length || !cfg.to.every(t => EMAIL_RE.test(t))) throw new Error('adresse e-mail invalide');
  if (cfg.user && cfg.security === 'none') throw new Error('authentification refusée sans chiffrement (choisissez TLS ou STARTTLS)');
  const timeout = 20_000;
  const sock: Socket | TLSSocket = cfg.security === 'tls'
    ? tlsConnect({ host: cfg.host, port: cfg.port, servername: cfg.host, minVersion: 'TLSv1.2' })
    : netConnect({ host: cfg.host, port: cfg.port });
  sock.setTimeout(timeout, () => sock.destroy(new Error('délai dépassé (serveur SMTP muet)')));
  let c = new Conn(sock);
  try {
    await c.reply([220]);
    let ehlo = await c.cmd(`EHLO ${heloHost}`, [250]);
    if (cfg.security === 'starttls') {
      if (!ehlo.some(l => /STARTTLS/i.test(l))) throw new Error('le serveur ne propose pas STARTTLS');
      await c.cmd('STARTTLS', [220]);
      sock.removeAllListeners('data'); sock.removeAllListeners('error'); sock.removeAllListeners('close');
      const secure = tlsConnect({ socket: sock, servername: cfg.host, minVersion: 'TLSv1.2' });
      await new Promise<void>((res, rej) => { secure.once('secureConnect', () => res()); secure.once('error', rej); });
      secure.setTimeout(timeout, () => secure.destroy(new Error('délai dépassé')));
      c = new Conn(secure);
      ehlo = await c.cmd(`EHLO ${heloHost}`, [250]);
    }
    if (cfg.user) {
      const auth = ehlo.find(l => /^250[- ]AUTH/i.test(l)) ?? '';
      if (/PLAIN/i.test(auth)) await c.cmd(`AUTH PLAIN ${Buffer.from(`\u0000${cfg.user}\u0000${cfg.pass ?? ''}`).toString('base64')}`, [235]);
      else { await c.cmd('AUTH LOGIN', [334]); await c.cmd(b64(cfg.user), [334]); await c.cmd(b64(cfg.pass ?? ''), [235]); }
    }
    await c.cmd(`MAIL FROM:<${cfg.from}>`, [250]);
    for (const t of cfg.to) await c.cmd(`RCPT TO:<${t}>`, [250, 251]);
    await c.cmd('DATA', [354]);
    const data = buildMessage(cfg, m, heloHost).replace(/^\./gm, '..'); // « dot-stuffing »
    c.sock.write(data.endsWith('\r\n') ? data : data + '\r\n');
    await c.cmd('.', [250]);
    c.write('QUIT');
  } finally { setTimeout(() => c.sock.destroy(), 200).unref(); }
}
