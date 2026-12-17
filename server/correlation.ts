// Corrélation à état : règles qui portent sur plusieurs événements (seuils, comptage distinct, séquences), avec déduplication.
// Pur et sans base de données : events.ts lui passe chaque événement classé et insère les alertes produites.
//   - seuil      : N événements d'un même type pour une même clé (IP source, compte, machine) en X minutes ;
//   - distinct   : N valeurs différentes d'un champ (ex. comptes visés) pour une même clé en X minutes ;
//   - séquence   : au moins N événements « avant » puis un événement « après » pour la même clé, en X minutes.
// Une alerte déjà émise pour une même règle et une même clé n'est pas réémise avant la fin de sa fenêtre de suppression.
import type { Rule } from './rules.ts';

export interface CorrEvent { ts: number; host: string; source: string; rules: string[]; fields: Record<string, string> }
export interface CorrAlert { rule: Rule; host: string; ts: number; msg: string; fields: Record<string, string> }

type Pred = (e: CorrEvent) => boolean;
interface Base { rule: Rule & { title: string }; match: Pred; key: (e: CorrEvent) => string | undefined; windowMin: number; describe: (key: string, n: number, e: CorrEvent) => string }
export type CorrRule =
  | (Base & { kind: 'threshold'; count: number })
  | (Base & { kind: 'distinct'; count: number; field: string })
  | (Base & { kind: 'sequence'; count: number; then: Pred });

const any = (...ids: string[]): Pred => e => e.rules.some(r => ids.includes(r));
const ip = (e: CorrEvent) => e.fields.src_ip && e.fields.src_ip !== '-' ? e.fields.src_ip : undefined;
const FAIL = ['SX-60122', 'SX-5710'];
const SUCCESS = ['SX-60124', 'SX-60125', 'SX-5715'];

export const CORRELATIONS: CorrRule[] = [
  { kind: 'threshold', count: 10, windowMin: 5, match: any('SX-60122'), key: e => ip(e) ?? (e.fields.user ? `${e.host}/${e.fields.user}` : undefined),
    rule: { id: 'SX-COR-1001', level: 10, mitre: 'T1110', tactic: 'Accès aux identifiants', title: 'Force brute Windows (≥ 10 échecs en 5 min)' },
    describe: (k, n) => `${n} échecs de connexion Windows en moins de 5 minutes depuis ${k}` },
  { kind: 'threshold', count: 10, windowMin: 5, match: any('SX-5710'), key: ip,
    rule: { id: 'SX-COR-1002', level: 10, mitre: 'T1110', tactic: 'Accès aux identifiants', title: 'Force brute SSH (≥ 10 échecs en 5 min)' },
    describe: (k, n) => `${n} échecs d'authentification SSH en moins de 5 minutes depuis ${k}` },
  { kind: 'distinct', count: 8, field: 'user', windowMin: 10, match: any(...FAIL), key: ip,
    rule: { id: 'SX-COR-1003', level: 11, mitre: 'T1110', tactic: 'Accès aux identifiants', title: 'Pulvérisation de mots de passe (≥ 8 comptes visés en 10 min)' },
    describe: (k, n) => `${n} comptes différents visés en moins de 10 minutes depuis ${k}` },
  { kind: 'sequence', count: 5, windowMin: 15, match: any(...FAIL), then: any(...SUCCESS), key: ip,
    rule: { id: 'SX-COR-1004', level: 13, mitre: 'T1110', tactic: 'Accès initial', title: 'Connexion réussie après une série d\'échecs' },
    describe: (k, n, e) => `${n} échecs puis une connexion réussie${e.fields.user ? ` (compte ${e.fields.user})` : ''} depuis ${k} sur ${e.host}` },
  { kind: 'threshold', count: 3, windowMin: 15, match: any('SX-60115'), key: e => e.host,
    rule: { id: 'SX-COR-1005', level: 11, mitre: 'T1110', tactic: 'Accès aux identifiants', title: 'Verrouillages de comptes en série (≥ 3 en 15 min)' },
    describe: (k, n) => `${n} comptes verrouillés en moins de 15 minutes sur ${k}` },
];
export const CORRELATION_RULES = CORRELATIONS.map(c => c.rule);

const MAX_KEYS = 50_000;
export class Correlator {
  /** Horodatages (et valeurs distinctes) observés par règle et par clé. */
  private seen = new Map<string, { ts: number; v?: string }[]>();
  /** Fin de suppression des doublons par règle et par clé. */
  private quiet = new Map<string, number>();
  private rules: CorrRule[]; private disabled: () => Set<string>; private dedupMs: () => number;
  constructor(rules: CorrRule[] = CORRELATIONS, disabled: () => Set<string> = () => new Set(), dedupMs: () => number = () => 0) {
    this.rules = rules; this.disabled = disabled; this.dedupMs = dedupMs;
  }

  push(e: CorrEvent): CorrAlert[] {
    const out: CorrAlert[] = [];
    const off = this.disabled();
    for (const c of this.rules) {
      if (off.has(c.rule.id)) continue;
      const key = c.key(e);
      if (!key) continue;
      const k = `${c.rule.id}|${key}`, win = c.windowMin * 60_000;
      if (c.kind === 'sequence' && c.then(e)) {
        const prior = this.window(k, e.ts, win);
        if (prior.length >= c.count) { this.fire(out, c, k, key, prior.length, e, win); this.seen.delete(k); }
        continue;
      }
      if (!c.match(e)) continue;
      const list = this.window(k, e.ts, win);
      list.push({ ts: e.ts, v: c.kind === 'distinct' ? e.fields[c.field] : undefined });
      this.store(k, list);
      if (c.kind === 'threshold' && list.length >= c.count) this.fire(out, c, k, key, list.length, e, win);
      if (c.kind === 'distinct') {
        const n = new Set(list.map(x => x.v).filter(Boolean)).size;
        if (n >= c.count) this.fire(out, c, k, key, n, e, win);
      }
    }
    return out;
  }

  private window(k: string, now: number, win: number) { return (this.seen.get(k) ?? []).filter(x => x.ts > now - win && x.ts <= now + 60_000); }
  private store(k: string, list: { ts: number; v?: string }[]) {
    this.seen.delete(k); this.seen.set(k, list.slice(-500));
    if (this.seen.size > MAX_KEYS) this.seen.delete(this.seen.keys().next().value as string); // la clé la plus ancienne
  }
  private fire(out: CorrAlert[], c: CorrRule, k: string, key: string, n: number, e: CorrEvent, win: number) {
    if ((this.quiet.get(k) ?? 0) > e.ts) return;
    this.quiet.set(k, e.ts + Math.max(win, this.dedupMs()));
    if (this.quiet.size > MAX_KEYS) for (const [qk, t] of this.quiet) if (t < e.ts) this.quiet.delete(qk);
    out.push({ rule: c.rule, host: e.host, ts: e.ts, msg: `${c.rule.title} : ${c.describe(key, n, e)}`,
      fields: { correlation: c.kind, key, count: String(n), window_min: String(c.windowMin), ...(e.fields.src_ip ? { src_ip: e.fields.src_ip } : {}), ...(e.fields.user ? { user: e.fields.user } : {}) } });
  }
}
