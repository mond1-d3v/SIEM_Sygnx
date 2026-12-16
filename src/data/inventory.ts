// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Inventaire modifiable : machines (nom, IP, site, zone) et zones réseau.
// Les données d'origine (mock.ts) ne sont jamais modifiées : seules les surcharges sont enregistrées,
// ce qui permet de revenir à l'état initial. Phase 2 : ces modifications passeront par l'API (CMDB).
import { useMemo } from 'react';
import { machines as base, DEMO, type Machine } from './mock';
import { persisted, useStore } from '../lib/persisted';
import { isPlainObject } from '../security/storage';

export type Gateway = 'core' | 'vpn';
export interface ZoneDef { id: string; label: string; site?: string; subnets: string[]; gateway: Gateway; color: string }
export interface MachineEdit { name?: string; ip?: string; site?: string; zone?: string | null }
export interface Inventory { v: 1; machines: Record<string, MachineEdit>; zones: ZoneDef[] }
export type Asset = Machine & { zone: string | null; origName: string };

export const ZONE_COLORS = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)', 'var(--s5)', 'var(--s6)', 'var(--s7)'];
export const DEFAULT_ZONES: ZoneDef[] = [
  { id: 'dmz', label: 'DMZ · VLAN 20', site: 'Paris DC1', subnets: ['10.0.20.0/24'], gateway: 'core', color: 'var(--s2)' },
  { id: 'srv', label: 'Serveurs · VLAN 30/40', site: 'Paris DC1', subnets: ['10.0.30.0/24', '10.0.40.0/24'], gateway: 'core', color: 'var(--s1)' },
  { id: 'pve', label: 'Cluster Proxmox', site: 'Paris DC1', subnets: ['10.0.10.0/24'], gateway: 'core', color: 'var(--s5)' },
  { id: 'rd', label: 'R&D / Utilisateurs', subnets: ['10.0.50.0/24', '10.0.100.0/24'], gateway: 'core', color: 'var(--s3)' },
  { id: 'lyon', label: 'Site Lyon · vSphere', site: 'Lyon DC2', subnets: ['10.20.0.0/16', '10.0.60.0/24'], gateway: 'vpn', color: 'var(--s7)' },
];
/** Zone d'origine de chaque machine (le pare-feu fw-edge-01 n'est dans aucune zone). */
export const DEFAULT_ZONE_OF: Record<string, string | null> = {
  m4: 'dmz', m5: 'dmz', m6: 'srv', m7: 'srv', m1: 'pve', m2: 'pve', m8: 'rd', m12: 'rd', m3: 'lyon', m11: 'lyon', m10: 'lyon', m9: null,
};
/** Hôte de virtualisation : la VM est reliée à son hôte tant qu'ils sont dans la même zone. */
export const HOST_OF: Record<string, string> = { m11: 'm3', m10: 'm3' };
/** Liens de cluster (redondance) entre machines d'une même zone. */
export const PEERS: [string, string][] = [['m1', 'm2']];

/* ------------------------------------------------------------------ Validation */
export const HOSTNAME_RE = /^(?=.{1,63}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i;
export function parseIPv4(s: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some(x => x > 255) || m.slice(1).some(x => x.length > 1 && x.startsWith('0'))) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
export const ipToStr = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
export function parseCidr(c: string): { net: number; bits: number } | null {
  const [ip, b] = c.trim().split('/'); const n = parseIPv4(ip ?? ''); const bits = Number(b);
  if (n === null || !Number.isInteger(bits) || bits < 8 || bits > 30) return null;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return { net: (n & mask) >>> 0, bits };
}
export function inCidr(ip: string, cidr: string) {
  const n = parseIPv4(ip); const c = parseCidr(cidr); if (n === null || !c) return false;
  const mask = (~0 << (32 - c.bits)) >>> 0; return ((n & mask) >>> 0) === c.net;
}
/** Première adresse libre des réseaux de la zone (on saute .0, .1 = passerelle et la diffusion). */
export function nextFreeIp(subnets: string[], used: Set<string>): string | null {
  for (const s of subnets) {
    const c = parseCidr(s); if (!c) continue;
    const size = 2 ** (32 - c.bits);
    for (let i = 10; i < size - 1 && i < 4096; i++) { const ip = ipToStr(c.net + i); if (!used.has(ip)) return ip; }
  }
  return null;
}
export const SITE_RE = /^[\p{L}\p{N} .,'’()/-]{2,40}$/u;
export const LABEL_RE = /^[\p{L}\p{N} .,'’()/&·+-]{2,40}$/u;

/* ------------------------------------------------------------------ Stockage */
const isGateway = (v: unknown): v is Gateway => v === 'core' || v === 'vpn';
const isZone = (v: unknown): v is ZoneDef =>
  isPlainObject(v) && typeof v.id === 'string' && /^[a-z0-9-]{1,40}$/.test(v.id) && typeof v.label === 'string' && LABEL_RE.test(v.label)
  && (v.site === undefined || (typeof v.site === 'string' && SITE_RE.test(v.site))) && Array.isArray(v.subnets) && v.subnets.every(s => typeof s === 'string' && parseCidr(s))
  && isGateway(v.gateway) && typeof v.color === 'string' && ZONE_COLORS.includes(v.color);
const isEdit = (v: unknown): v is MachineEdit =>
  isPlainObject(v) && (v.name === undefined || (typeof v.name === 'string' && HOSTNAME_RE.test(v.name)))
  && (v.ip === undefined || (typeof v.ip === 'string' && parseIPv4(v.ip) !== null))
  && (v.site === undefined || (typeof v.site === 'string' && SITE_RE.test(v.site)))
  && (v.zone === undefined || v.zone === null || typeof v.zone === 'string');
const isInventory = (v: unknown): v is Inventory =>
  isPlainObject(v) && v.v === 1 && isPlainObject(v.machines) && Object.entries(v.machines).every(([k, e]) => /^[\w.-]{1,64}$/.test(k) && isEdit(e))
  && Array.isArray(v.zones) && v.zones.length <= 30 && v.zones.every(isZone) && new Set(v.zones.map(z => (z as ZoneDef).id)).size === v.zones.length;

export const initialInventory = (): Inventory => ({ v: 1, machines: {}, zones: DEMO ? DEFAULT_ZONES.map(z => ({ ...z, subnets: [...z.subnets] })) : [] });

/** Espace réel : zone créée automatiquement pour chaque site déclaré sur les agents. */
export const autoZoneId = (site: string) => 'site-' + (site.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 34) || 'local');
export function autoZone(site: string, ips: string[], index: number): ZoneDef {
  const subnets = [...new Set(ips.map(ip => ip.split('.').slice(0, 3).join('.') + '.0/24').filter(c => parseCidr(c)))].slice(0, 6);
  const label = (site && LABEL_RE.test(site) ? site : 'Réseau local').slice(0, 40);
  return { id: autoZoneId(site), label, ...(site && SITE_RE.test(site) ? { site } : {}), subnets, gateway: 'core', color: ZONE_COLORS[index % ZONE_COLORS.length] };
}
export const inventory = persisted<Inventory>('vigilo-inventory', isInventory, initialInventory);

export function resolve(inv: Inventory): Asset[] {
  return base.map(m => {
    const e = inv.machines[m.id] ?? {};
    let zone = e.zone !== undefined ? e.zone : DEMO ? DEFAULT_ZONE_OF[m.id] ?? null : autoZoneId(m.site ?? '');
    if (zone && !inv.zones.some(z => z.id === zone)) zone = null; // zone supprimée
    return { ...m, name: e.name ?? m.name, ip: e.ip ?? m.ip, site: e.site ?? m.site, zone, origName: m.name };
  });
}

/** Machines avec les modifications de l'utilisateur, mises à jour en direct dans toutes les pages. */
export function useAssets(): Asset[] {
  const inv = useStore(inventory);
  return useMemo(() => resolve(inv), [inv]);
}
export const useInventory = () => useStore(inventory);
