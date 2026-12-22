import { PAGE_HELP } from '../data/help';
import { useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent } from 'react';
import { Globe, Network, RefreshCw, Maximize2, Minimize2, Cloud, Router, X, Pencil, RotateCcw, Plus, Move, Link2, Wand2, AlertTriangle, Trash2, Siren, CheckCircle2, WifiOff } from 'lucide-react';
import { Card, BrandIcon, Meter, SevBadge, Segmented, Modal, IconTile, Help } from '../components/ui';
import { scoreColor, kindMeta } from '../components/meta';
import { toast } from '../components/toast';
import { MachineAvatar, StatusLabel } from '../components/machine';
import { cves, findings, machines as fleet, DEMO } from '../data/mock';
import { useRemote, refresh, currentUser } from '../data/remote';
import { EmptyFleet } from '../components/DeployAgents';
import { IdentityApply } from '../components/IdentityApply';
import {
  useAssets, useInventory, inventory, initialInventory, effectiveZones, HOST_OF, PEERS, ZONE_COLORS, HOSTNAME_RE, SITE_RE, LABEL_RE,
  parseIPv4, parseCidr, inCidr, nextFreeIp, ipToStr, resolve, type Asset, type ZoneDef, type Gateway, type Inventory,
} from '../data/inventory';
import { persisted, useStore } from '../lib/persisted';
import { isPlainObject, readJson } from '../security/storage';
import { record, diff } from '../activity/journal';
import { useLive } from '../live';
import { useOpenIncidents, type Inc } from '../data/incidents';

/* ------------------------------------------------------------------ Géométrie et disposition */
const W = 1200, H_MIN = 760;
const PAD = 8, HEAD = 26; // marge intérieure des zones, hauteur de leur titre
type Pt = { x: number; y: number };
type Rect = { x: number; y: number; w: number; h: number };
type Layout = { v: 1; nodes: Record<string, Pt>; zones: Record<string, Rect> };
type Special = 'inet' | 'aws' | 'core' | 'vpn';
const SPECIAL: Partial<Record<Special, { label: string; sub: string; icon: 'internet' | 'switch' | 'aws' | 'vpn' }>> = DEMO ? {
  inet: { label: 'Internet', sub: '2 liens · 1 Gb/s', icon: 'internet' },
  aws: { label: 'AWS eu-west-3', sub: 'Connecteur en erreur', icon: 'aws' },
  core: { label: 'core-sw-01', sub: 'Cœur de réseau · 48 ports', icon: 'switch' },
  vpn: { label: 'VPN site-à-site', sub: 'IPsec · Paris ↔ Lyon', icon: 'vpn' },
} : {
  // Espace réel : seuls des éléments génériques, jamais d'équipement inventé.
  inet: { label: 'Internet', sub: 'Accès extérieur', icon: 'internet' },
  core: { label: 'Réseau local', sub: 'Passerelle des zones', icon: 'switch' },
  vpn: { label: 'VPN site-à-site', sub: 'Sites distants', icon: 'vpn' },
};
const isSpecial = (id: string): id is Special => id in SPECIAL;

const DEFAULT_LAYOUT: Layout = !DEMO ? { v: 1, nodes: { inet: { x: 600, y: 50 }, core: { x: 600, y: 170 }, vpn: { x: 1040, y: 170 } }, zones: {} } : {
  v: 1,
  nodes: {
    inet: { x: 600, y: 50 }, aws: { x: 1040, y: 50 }, m9: { x: 600, y: 160 }, core: { x: 600, y: 270 }, vpn: { x: 1040, y: 270 },
    m4: { x: 110, y: 430 }, m5: { x: 110, y: 545 }, m6: { x: 330, y: 430 }, m7: { x: 330, y: 545 }, m1: { x: 560, y: 430 }, m2: { x: 560, y: 545 },
    m8: { x: 780, y: 430 }, m12: { x: 780, y: 545 }, m3: { x: 1000, y: 430 }, m11: { x: 1000, y: 545 }, m10: { x: 1090, y: 640 },
  },
  zones: {
    dmz: { x: 15, y: 350, w: 200, h: 270 }, srv: { x: 230, y: 350, w: 200, h: 270 }, pve: { x: 460, y: 350, w: 200, h: 270 },
    rd: { x: 690, y: 350, w: 200, h: 270 }, lyon: { x: 905, y: 350, w: 285, h: 340 },
  },
};
const num = (v: unknown, max: number, min = -max) => typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max;
const isPt = (v: unknown): v is Pt => isPlainObject(v) && num(v.x, 5000) && num(v.y, 5000);
const isRect = (v: unknown): v is Rect => isPlainObject(v) && num(v.x, 5000) && num(v.y, 5000) && num(v.w, 5000, 1) && num(v.h, 5000, 1);
const isLayout = (v: unknown): v is Layout => isPlainObject(v) && v.v === 1 && isPlainObject(v.nodes) && Object.values(v.nodes).every(isPt) && isPlainObject(v.zones) && Object.values(v.zones).every(isRect);
const layoutStore = persisted<Layout>('vigilo-topology', isLayout, () => structuredClone(DEFAULT_LAYOUT));

const DEF_HALF = { w: 86, h: 24 }; // demi-taille d'un nœud avant mesure
const clamp = (v: number, a: number, b: number) => (a > b ? (a + b) / 2 : Math.min(b, Math.max(a, v)));
const canvasHeight = (l: Layout) => Math.max(H_MIN, ...Object.values(l.zones).map(z => z.y + z.h + 20), ...Object.values(l.nodes).map(n => n.y + 40));
const inside = (p: Pt, z: Rect) => p.x >= z.x && p.x <= z.x + z.w && p.y >= z.y && p.y <= z.y + z.h;

/** Place un nœud dans une case libre de la zone ; agrandit la zone vers le bas s'il n'y a plus de place. */
function placeInZone(l: Layout, zoneId: string, nodeId: string, members: string[], half: (id: string) => { w: number; h: number }): Layout {
  const z = l.zones[zoneId]; if (!z) return l;
  const hs = half(nodeId); const stepX = hs.w * 2 + 14, stepY = hs.h * 2 + 18;
  const others = members.filter(id => id !== nodeId && l.nodes[id]).map(id => ({ ...l.nodes[id], ...half(id) }));
  const free = (p: Pt) => others.every(o => Math.abs(o.x - p.x) >= o.w + hs.w + 6 || Math.abs(o.y - p.y) >= o.h + hs.h + 6);
  let zone = z;
  for (let grow = 0; grow < 8; grow++) {
    for (let y = zone.y + HEAD + hs.h + 4; y + hs.h + PAD <= zone.y + zone.h; y += stepY)
      for (let x = zone.x + PAD + hs.w; x + hs.w + PAD <= zone.x + zone.w; x += stepX)
        if (free({ x, y })) return { ...l, zones: { ...l.zones, [zoneId]: zone }, nodes: { ...l.nodes, [nodeId]: { x, y } } };
    zone = { ...zone, h: zone.h + stepY, w: Math.max(zone.w, hs.w * 2 + PAD * 2) };
  }
  return { ...l, zones: { ...l.zones, [zoneId]: zone }, nodes: { ...l.nodes, [nodeId]: { x: zone.x + zone.w / 2, y: zone.y + zone.h - hs.h - PAD } } };
}
/** Complète la disposition : géométrie des nouvelles zones, machines sans position ou hors de leur zone
 *  (modification faite ailleurs, autre onglet, données d'une ancienne version). Fonction pure. */
function normalize(l: Layout, assets: Asset[], zones: ZoneDef[]): Layout {
  let out = l;
  for (const z of zones) if (!out.zones[z.id]) out = { ...out, zones: { ...out.zones, [z.id]: freeZoneRect(out) } };
  for (const a of assets) {
    const p = out.nodes[a.id]; const z = a.zone ? out.zones[a.zone] : undefined;
    if (a.zone && z && (!p || !inside(p, z))) out = placeInZone(out, a.zone, a.id, assets.filter(x => x.zone === a.zone).map(x => x.id), () => DEF_HALF);
    else if (!p) out = { ...out, nodes: { ...out.nodes, [a.id]: { x: W / 2, y: canvasHeight(out) - 40 } } };
  }
  return out;
}
/** Emplacement libre pour une nouvelle zone : sous les zones existantes. */
function freeZoneRect(l: Layout): Rect {
  const bottom = Math.max(350, ...Object.values(l.zones).map(z => z.y + z.h));
  return { x: 15, y: bottom + 20, w: 240, h: 170 };
}

/* ------------------------------------------------------------------ Liens */
type LinkType = 'wan' | 'lan' | 'vpn' | 'err';
type Link = { a: string; b: string; t: LinkType }; // a = amont, b = aval (dépendant)
const BASE_LINKS: Link[] = DEMO ? [{ a: 'inet', b: 'm9', t: 'wan' }, { a: 'aws', b: 'm9', t: 'err' }, { a: 'm9', b: 'core', t: 'lan' }, { a: 'core', b: 'vpn', t: 'vpn' }]
  : [{ a: 'inet', b: 'core', t: 'wan' }, { a: 'core', b: 'vpn', t: 'vpn' }];
function computeLinks(assets: Asset[], zones: ZoneDef[]): Link[] {
  const zoneOf = Object.fromEntries(assets.map(a => [a.id, a.zone]));
  const out = [...BASE_LINKS];
  for (const a of assets) {
    if (DEMO && a.id === 'm9') continue; // pare-feu : liens de base
    const host = HOST_OF[a.id];
    if (host && zoneOf[host] && zoneOf[host] === a.zone) { out.push({ a: host, b: a.id, t: 'lan' }); continue; }
    const gw: Gateway = zones.find(z => z.id === a.zone)?.gateway ?? 'core';
    out.push({ a: gw, b: a.id, t: gw === 'vpn' ? 'vpn' : 'lan' });
  }
  for (const [p, q] of PEERS) if (zoneOf[p] && zoneOf[p] === zoneOf[q]) out.push({ a: p, b: q, t: 'lan' });
  return out;
}
const TYPE_LABEL: Record<LinkType, string> = { lan: 'LAN', wan: 'WAN', vpn: 'VPN', err: 'en erreur' };

// Réglage « Animations de l'interface » (Paramètres > Général) ; actif par défaut.
const motionEnabled = () => readJson('vigilo-settings', isPlainObject, {}).motion !== false;

type Drag = { kind: 'node' | 'zone' | 'resize'; id: string; cx: number; cy: number; start: Layout; last: Layout; moved: boolean; sx: number; sy: number };

export default function Topology() {
  const live = useLive();
  const openInc = useOpenIncidents();
  const remote = useRemote();
  // Espace réel : l'inventaire est partagé par l'équipe, seuls les administrateurs le modifient.
  const canEdit = DEMO || currentUser().role === 'admin';
  const assets = useAssets();
  const inv = useInventory();
  const stored = useStore(layoutStore);
  const [raw, setLayout] = useState<Layout>(stored);
  const [sel, setSel] = useState<string | null>(DEMO ? 'm9' : null);
  const [layer, setLayer] = useState('logique');
  const [editM, setEditM] = useState<Asset | null>(null);
  const [editZ, setEditZ] = useState<ZoneDef | 'new' | null>(null);
  const [reset, setReset] = useState(false);
  const [changes, setChanges] = useState<{ id: string; added: string[]; removed: string[] } | null>(null);
  const [full, setFull] = useState(false);
  const canvas = useRef<HTMLDivElement>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const nodeEls = useRef<Record<string, HTMLElement | null>>({});
  const drag = useRef<Drag | null>(null);
  const [motion] = useState(motionEnabled);

  // Le magasin peut changer ailleurs (autre onglet, réinitialisation) : on resynchronise hors glisser-déposer.
  const [seen, setSeen] = useState(stored);
  if (stored !== seen) { setSeen(stored); setLayout(stored); }
  useEffect(() => { const f = () => setFull(document.fullscreenElement === wrap.current); document.addEventListener('fullscreenchange', f); return () => document.removeEventListener('fullscreenchange', f); }, []);

  const zones = useMemo(() => effectiveZones(inv), [inv, remote.version]); // eslint-disable-line react-hooks/exhaustive-deps
  const layout = useMemo(() => normalize(raw, assets, zones), [raw, assets, zones]);
  const H = canvasHeight(layout);
  const byId = useMemo(() => Object.fromEntries(assets.map(a => [a.id, a])), [assets]);
  const hasVpn = DEMO || zones.some(z => z.gateway === 'vpn');
  const links = useMemo(() => computeLinks(assets, zones).filter(l => hasVpn || (l.a !== 'vpn' && l.b !== 'vpn')), [assets, zones, hasVpn]);
  const membersOf = (zid: string) => assets.filter(a => a.zone === zid).map(a => a.id);
  const nodeIds = useMemo(() => [...Object.keys(SPECIAL).filter(k => hasVpn || k !== 'vpn'), ...assets.map(a => a.id)], [assets, hasVpn]);
  const pos = (id: string): Pt => layout.nodes[id] ?? { x: W / 2, y: H - 40 };
  const nodeName = (id: string) => (isSpecial(id) ? SPECIAL[id]!.label : byId[id]?.name ?? id);

  const scale = () => { const r = canvas.current?.getBoundingClientRect(); return { sx: (r?.width || W) / W, sy: (r?.height || H) / H }; };
  const half = (id: string) => {
    const el = nodeEls.current[id]; const { sx, sy } = scale();
    return el ? { w: el.offsetWidth / 2 / sx, h: el.offsetHeight / 2 / sy } : DEF_HALF;
  };
  /** Position autorisée d'un nœud : dans sa zone (s'il en a une), sinon dans le canevas. */
  const constrain = (l: Layout, id: string, p: Pt): Pt => {
    const hs = half(id); const zid = byId[id]?.zone; const z = zid ? l.zones[zid] : undefined;
    if (z) return { x: clamp(p.x, z.x + PAD + hs.w, z.x + z.w - PAD - hs.w), y: clamp(p.y, z.y + HEAD + hs.h, z.y + z.h - PAD - hs.h) };
    const Hc = canvasHeight(l);
    return { x: clamp(p.x, hs.w + 4, W - hs.w - 4), y: clamp(p.y, hs.h + 4, Hc - hs.h - 4) };
  };


  /* -------------------------------------------------------------- Glisser-déposer */
  const begin = (kind: Drag['kind'], id: string) => (e: RPointerEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    e.stopPropagation();
    e.currentTarget.setPointerCapture(e.pointerId);
    const { sx, sy } = scale();
    drag.current = { kind, id, cx: e.clientX, cy: e.clientY, start: layout, last: layout, moved: false, sx, sy };
  };
  const move = (e: RPointerEvent<HTMLElement>) => {
    const d = drag.current; if (!d) return;
    const px = e.clientX - d.cx, py = e.clientY - d.cy;
    if (!d.moved && Math.hypot(px, py) < 4) return; // en dessous : simple clic
    d.moved = true;
    const dx = px / d.sx, dy = py / d.sy; const s = d.start; const Hs = canvasHeight(s);
    const apply = (l: Layout) => { d.last = l; setLayout(l); };
    if (d.kind === 'node') {
      const p = s.nodes[d.id] ?? { x: W / 2, y: Hs - 40 };
      apply({ ...s, nodes: { ...s.nodes, [d.id]: constrain(s, d.id, { x: p.x + dx, y: p.y + dy }) } });
    } else if (d.kind === 'zone') {
      const z = s.zones[d.id];
      const mx = clamp(dx, -z.x, W - z.x - z.w), my = clamp(dy, -z.y, Hs - z.y - z.h);
      const nodes = { ...s.nodes }; for (const id of membersOf(d.id)) if (nodes[id]) nodes[id] = { x: nodes[id].x + mx, y: nodes[id].y + my };
      apply({ ...s, zones: { ...s.zones, [d.id]: { ...z, x: z.x + mx, y: z.y + my } }, nodes });
    } else {
      const z = s.zones[d.id];
      // Une zone ne peut pas devenir plus petite que les machines qu'elle contient.
      let minW = 170, minH = 110;
      for (const id of membersOf(d.id)) { const p = s.nodes[id]; if (!p) continue; const hs = half(id); minW = Math.max(minW, p.x + hs.w + PAD - z.x); minH = Math.max(minH, p.y + hs.h + PAD - z.y); }
      apply({ ...s, zones: { ...s.zones, [d.id]: { ...z, w: clamp(z.w + dx, minW, W - z.x), h: clamp(z.h + dy, minH, Hs - z.y) } } });
    }
  };
  const end = () => {
    const d = drag.current; drag.current = null; if (!d) return;
    if (!d.moved) { setChanges(null); setSel(d.kind === 'node' ? d.id : 'zone:' + d.id); return; }
    commitLayout(d.last);
    const zl = zones.find(z => z.id === d.id)?.label ?? d.id;
    record({ category: 'topology', result: 'info',
      action: d.kind === 'node' ? `Déplacement de « ${nodeName(d.id)} » dans la cartographie` : d.kind === 'zone' ? `Déplacement de la zone « ${zl} »` : `Redimensionnement de la zone « ${zl} »`,
      target: d.kind === 'node' ? nodeName(d.id) : zl });
  };

  /* -------------------------------------------------------------- Actions */
  const linkLabel = (l: Link, self: string, name = nodeName) => `${name(l.a === self ? l.b : l.a)} (${TYPE_LABEL[l.t]})`;
  const linksOf = (id: string, list = links) => list.filter(l => l.a === id || l.b === id);
  const commitLayout = (l: Layout) => { setLayout(l); setSeen(l); layoutStore.set(l); };

  type Next = { name: string; ip: string; site: string; zone: string | null };
  const [identity, setIdentity] = useState<{ m: Asset; next: Next } | null>(null);
  const saveMachine = (m: Asset, next: Next) => {
    // Démo : les pare-feu et NAS sont supervisés par syslog, sans agent (comme dans la réalité).
    const agentMachine = DEMO ? !['firewall', 'nas'].includes(m.kind) : !!m.agent;
    if (agentMachine && (next.name !== m.name || next.ip !== m.ip)) { setEditM(null); setIdentity({ m, next }); return; }
    commitMachine(m, next);
  };
  const commitMachine = (m: Asset, next: Next) => {
    const zl = (id: string | null) => zones.find(z => z.id === id)?.label ?? 'Hors zone';
    const ch = diff({ name: m.name, ip: m.ip, site: m.site, zone: zl(m.zone) }, { name: next.name, ip: next.ip, site: next.site, zone: zl(next.zone) }, { name: 'Nom', ip: 'Adresse IP', site: 'Site', zone: 'Zone' });
    if (!ch.length) { setEditM(null); return; }
    const oldLinks = linksOf(m.id).map(l => linkLabel(l, m.id));
    // On n'enregistre que les écarts par rapport à l'état d'origine.
    const origin = resolve(initialInventory()).find(a => a.id === m.id)!;
    const edit: Record<string, string | null> = {};
    if (next.name !== origin.name) edit.name = next.name;
    if (next.ip !== origin.ip) edit.ip = next.ip;
    if (next.site !== origin.site) edit.site = next.site;
    if (next.zone !== origin.zone) edit.zone = next.zone;
    const nextInv: Inventory = { ...inv, machines: { ...inv.machines, [m.id]: edit } };
    const resolved = resolve(nextInv);
    if (next.zone !== m.zone && next.zone) commitLayout(placeInZone(layout, next.zone, m.id, resolved.filter(a => a.zone === next.zone).map(a => a.id), half));
    inventory.set(nextInv);
    const names = (id: string) => (isSpecial(id) ? SPECIAL[id]!.label : resolved.find(a => a.id === id)?.name ?? id);
    const newLinks = linksOf(m.id, computeLinks(resolved, nextInv.zones)).map(l => linkLabel(l, m.id, names));
    const oldNorm = oldLinks.map(x => x.replace(m.name, next.name));
    const added = newLinks.filter(x => !oldNorm.includes(x)), removed = oldNorm.filter(x => !newLinks.includes(x));
    record({ category: 'inventory', action: `Modification de la machine « ${m.name} »`, target: next.name,
      changes: [...ch, ...added.map(x => `Nouvelle connexion : ${x}`), ...removed.map(x => `Connexion supprimée : ${x}`)] });
    setChanges(added.length || removed.length ? { id: m.id, added, removed } : null);
    toast(`« ${next.name} » mis à jour${added.length ? ` · ${added.length} nouvelle(s) connexion(s)` : ''}`);
    setSel(m.id); setEditM(null);
  };

  const saveZone = (z: ZoneDef | null, next: ZoneDef, applySite: boolean) => {
    const members = z ? assets.filter(a => a.zone === z.id) : [];
    const machinesEdit = { ...inv.machines };
    const siteChanges: string[] = [];
    if (z && applySite && next.site && next.site !== z.site) {
      for (const a of members) if (a.site !== next.site) { machinesEdit[a.id] = { ...machinesEdit[a.id], site: next.site }; siteChanges.push(`Site de ${a.name} : ${a.site} → ${next.site}`); }
    }
    inventory.set({ ...inv, machines: machinesEdit, zones: z ? zones.map(x => (x.id === z.id ? next : x)) : [...zones, next] });
    const gw = (g: Gateway) => (g === 'core' ? 'Cœur de réseau' : 'VPN site-à-site');
    record({ category: 'inventory', action: z ? `Modification de la zone « ${z.label} »` : `Création de la zone « ${next.label} »`, target: next.label,
      changes: [...diff(z ? { label: z.label, site: z.site, subnets: z.subnets, gateway: gw(z.gateway) } : {}, { label: next.label, site: next.site, subnets: next.subnets, gateway: gw(next.gateway) },
        { label: 'Nom', site: 'Site', subnets: 'Réseaux', gateway: 'Raccordement' }), ...siteChanges] });
    toast(z ? `Zone « ${next.label} » mise à jour` : `Zone « ${next.label} » créée`);
    setSel('zone:' + next.id); setEditZ(null);
  };
  const deleteZone = (z: ZoneDef) => {
    inventory.set({ ...inv, zones: zones.filter(x => x.id !== z.id) });
    const rest = { ...layout.zones }; delete rest[z.id]; commitLayout({ ...layout, zones: rest });
    record({ category: 'inventory', action: `Suppression de la zone « ${z.label} »`, target: z.label });
    toast(`Zone « ${z.label} » supprimée`, 'crit'); setSel(null); setEditZ(null);
  };
  const doReset = (alsoData: boolean) => {
    const before = resolve(inv);
    const nextInv = alsoData ? initialInventory() : inv;
    // Disposition de départ ; les zones créées par l'utilisateur sont replacées sous les autres.
    let l: Layout = structuredClone(DEFAULT_LAYOUT);
    for (const z of nextInv.zones) if (!l.zones[z.id]) l = { ...l, zones: { ...l.zones, [z.id]: freeZoneRect(l) } };
    const res = resolve(nextInv);
    for (const a of res) {
      const p = l.nodes[a.id]; const z = a.zone ? l.zones[a.zone] : undefined;
      if (a.zone && z && (!p || !inside(p, z))) l = placeInZone(l, a.zone, a.id, res.filter(x => x.zone === a.zone).map(x => x.id), half);
    }
    if (alsoData) inventory.set(nextInv);
    commitLayout(l); setChanges(null);
    const restored = alsoData ? before.filter(a => { const o = res.find(x => x.id === a.id)!; return o.name !== a.name || o.ip !== a.ip || o.site !== a.site || o.zone !== a.zone; }) : [];
    record({ category: 'topology', action: alsoData ? 'Réinitialisation de la cartographie et de l\'inventaire' : 'Réinitialisation de l\'affichage de la cartographie',
      changes: restored.map(a => `${a.name} restauré à l'état d'origine`) });
    toast(alsoData ? 'Cartographie et inventaire réinitialisés' : 'Affichage réinitialisé', 'info');
    setReset(false);
  };
  const toggleFull = () => { if (document.fullscreenElement) void document.exitFullscreen(); else void wrap.current?.requestFullscreen(); };

  const m = sel && byId[sel] ? byId[sel] : undefined;
  const selZone = sel?.startsWith('zone:') ? zones.find(z => 'zone:' + z.id === sel) : undefined;
  const selSpecial = sel && isSpecial(sel) ? sel : undefined;
  const closePanel = () => { setSel(null); setChanges(null); };

  /* -------------------------------------------------------------- Où ça coince : incidents ouverts, machines hors ligne, score faible */
  const incOf = (a: Asset): Inc[] => openInc.filter(i => { const h = i.host.toLowerCase(); return h === a.name.toLowerCase() || h === a.origName.toLowerCase(); });
  const problems = assets.map(a => {
    const inc = incOf(a); const off = a.status === 'offline'; const weak = a.score < 60;
    const level = Math.max(0, ...inc.map(i => i.level));
    return { a, inc, off, weak, level, rank: (inc.length ? 100 + level : 0) + (off ? 50 : 0) + (weak ? 10 : 0) };
  }).filter(p => p.rank > 0).sort((x, y) => y.rank - x.rank);
  const problemOf = (id: string) => problems.find(p => p.a.id === id);
  const zoneProblems = (zid: string) => problems.filter(p => p.a.zone === zid).length;

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Cartographie de l'infrastructure<Help text={PAGE_HELP.topology} label="Cartographie de l'infrastructure" /></h1><p className="page-sub">Glissez les zones et les machines, agrandissez une zone par son coin, cliquez sur un élément pour le modifier</p></div>
        <div className="page-actions">
          <Segmented value={layer} onChange={setLayer} options={[{ v: 'logique', l: 'Logique' }, { v: 'physique', l: 'Physique' }, { v: 'risques', l: 'Risques' }]} />
          {canEdit && <button className="btn" onClick={() => setEditZ('new')}><Plus size={15} />Zone</button>}
          {DEMO ? <button className="btn" onClick={() => { record({ category: 'topology', action: 'Redécouverte réseau lancée', result: 'info' }); toast('Redécouverte lancée (Nmap + LLDP + connecteurs)', 'info'); }}><RefreshCw size={15} />Redécouvrir</button> : <button className="btn" onClick={() => { void refresh().then(() => toast('Cartographie actualisée à partir des agents', 'info')); }}><RefreshCw size={15} />Actualiser</button>}
          <button className="btn" onClick={() => setReset(true)}><RotateCcw size={15} />Réinitialiser</button>
          <button className="btn" onClick={toggleFull}>{full ? <Minimize2 size={15} /> : <Maximize2 size={15} />}{full ? 'Quitter' : 'Plein écran'}</button>
        </div>
      </div>
      {!DEMO && !fleet.length && <Card style={{ marginBottom: 16 }}><EmptyFleet compact what="machines et leurs zones" /></Card>}
      <div className="grid g-12">
        {assets.length > 0 && <Card className="c-12" style={{ padding: '12px 16px' }}>
          {problems.length ? <div className="row wrap" style={{ gap: 8 }}>
            <b className="row" style={{ gap: 6, color: 'var(--crit-ink)', fontSize: 13.5 }}><AlertTriangle size={16} />{problems.length} machine{problems.length > 1 ? 's' : ''} à regarder</b>
            {problems.slice(0, 8).map(p => (
              <button key={p.a.id} className={`chip ${sel === p.a.id ? 'on' : ''}`} onClick={() => setSel(p.a.id)} title="Afficher sur la carte">
                {p.inc.length ? <Siren size={13} color="var(--crit)" /> : p.off ? <WifiOff size={13} /> : <AlertTriangle size={13} color="var(--warn)" />}
                <b>{p.a.name}</b>
                <span className="faint">{[p.inc.length && `${p.inc.length} incident${p.inc.length > 1 ? 's' : ''} (niv. ${p.level})`, p.off && 'hors ligne', p.weak && `score ${p.a.score}`].filter(Boolean).join(' · ')}</span>
              </button>))}
            {problems.length > 8 && <span className="faint" style={{ fontSize: 12.5 }}>+ {problems.length - 8} autres</span>}
          </div> : <div className="row" style={{ gap: 8, color: 'var(--good)', fontSize: 13.5 }}><CheckCircle2 size={16} /><b>Rien à signaler</b><span className="faint">aucun incident ouvert, toutes les machines répondent.</span></div>}
        </Card>}
        <Card className="c-12" style={{ padding: 12 }}>
          <div ref={wrap} className={full ? 'topo-full' : ''}>
            <div ref={canvas} className={`topo ${motion ? '' : 'still'}`} onPointerMove={move} onPointerUp={end} onPointerCancel={end}
              onPointerDown={closePanel} style={{ aspectRatio: `${W} / ${H}` }}>
              {zones.map(z => { const r = layout.zones[z.id]; if (!r) return null; return (
                <div key={z.id} className={`topo-zone ${sel === 'zone:' + z.id ? 'on' : ''}`} style={{ left: `${r.x / W * 100}%`, top: `${r.y / H * 100}%`, width: `${r.w / W * 100}%`, height: `${r.h / H * 100}%`, ['--zc' as string]: z.color }}>
                  <div className="topo-zone-head" onPointerDown={begin('zone', z.id)} title="Glisser pour déplacer la zone et ses machines · cliquer pour la modifier">
                    <Move size={11} />{z.label}{layer === 'physique' && z.site && <span className="topo-site">{z.site}</span>}{zoneProblems(z.id) > 0 && <span className="topo-zone-alert" title="Machines à regarder dans cette zone"><AlertTriangle size={10} />{zoneProblems(z.id)}</span>}
                  </div>
                  <div className="topo-resize" onPointerDown={begin('resize', z.id)} title="Agrandir / réduire" aria-label={`Redimensionner ${z.label}`} />
                </div>); })}
              <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="topo-links">
                {links.map(l => {
                  const p = pos(l.a), q = pos(l.b); const my = (p.y + q.y) / 2;
                  const d = Math.abs(p.x - q.x) < 2 || Math.abs(p.y - q.y) < 10 ? `M${p.x},${p.y} L${q.x},${q.y}` : `M${p.x},${p.y} C${p.x},${my} ${q.x},${my} ${q.x},${q.y}`;
                  const color = l.t === 'err' ? 'var(--crit)' : l.t === 'vpn' ? 'var(--s7)' : l.t === 'wan' ? 'var(--s2)' : 'var(--accent)';
                  const hot = sel === l.a || sel === l.b;
                  return <g key={`${l.a}-${l.b}`}>
                    <path d={d} fill="none" stroke={color} strokeOpacity={hot ? .45 : .2} strokeWidth={hot ? 5 : 3} vectorEffect="non-scaling-stroke" />
                    <path d={d} fill="none" stroke={color} strokeWidth={hot ? 2.4 : 1.8} strokeDasharray={l.t === 'err' ? '4 6' : '6 10'} vectorEffect="non-scaling-stroke" className={l.t === 'err' ? '' : 'topo-flow'} />
                  </g>;
                })}
              </svg>
              {nodeIds.map(id => {
                const p = pos(id); const mm = byId[id];
                const risk = mm && layer === 'risques' ? (mm.score < 60 ? 'var(--crit)' : mm.score < 80 ? 'var(--warn)' : 'var(--good)') : undefined;
                const pb = problemOf(id);
                return (
                  <button key={id} ref={el => { nodeEls.current[id] = el; }} className={`topo-node ${sel === id ? 'on' : ''} ${changes?.id === id ? 'moved' : ''} ${pb?.inc.length ? 'alert' : ''} ${mm?.status === 'offline' ? 'off' : ''}`} onPointerDown={begin('node', id)}
                    onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSel(id); } }}
                    style={{ left: `${p.x / W * 100}%`, top: `${p.y / H * 100}%`, borderColor: sel === id ? undefined : risk }} aria-label={nodeName(id)}>
                    {mm ? <MachineAvatar m={mm} size={30} /> : <SpecialIcon k={SPECIAL[id as Special]!.icon} />}
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 650, fontSize: 12.5, whiteSpace: 'nowrap' }}>{nodeName(id)}</div>
                      <div className="faint" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>{mm ? (mm.status === 'offline' ? `${mm.ip} · hors ligne` : `${mm.ip} · CPU ${(live.byId[mm.id]?.cpu ?? 0).toFixed(0)} %`) : SPECIAL[id as Special]?.sub}</div>
                    </div>
                    {mm && <span className={`status-dot ${mm.status === 'online' ? 'good' : mm.status === 'warning' ? 'warn' : 'off'}`} style={{ marginLeft: 'auto' }} />}
                    {pb && pb.inc.length > 0 && <span className="topo-badge" title={`${pb.inc.length} incident(s) ouvert(s), niveau ${pb.level}`}><Siren size={10} />{pb.inc.length}</span>}
                  </button>
                );
              })}

              {(m || selZone || selSpecial) && (
                <div className="topo-panel" onPointerDown={e => e.stopPropagation()}>
                  <Card title={m ? 'Machine' : selZone ? 'Zone' : 'Équipement'}
                    right={<div className="row" style={{ gap: 6 }}>
                      {m && canEdit && <button className="btn sm" onClick={() => setEditM(m)}><Pencil size={13} />Modifier</button>}
                      {selZone && canEdit && <button className="btn sm" onClick={() => setEditZ(selZone)}><Pencil size={13} />Modifier</button>}
                      <button className="icon-btn" style={{ width: 28, height: 28 }} onClick={closePanel} aria-label="Fermer"><X size={14} /></button></div>}>
                    {m && <>
                      <div className="row" style={{ gap: 12, marginBottom: 14 }}><MachineAvatar m={m} size={46} /><div style={{ marginLeft: 4, minWidth: 0 }}><b style={{ fontSize: 15 }}>{m.name}</b><div className="faint" style={{ fontSize: 12 }}>{kindMeta(m.kind).label}</div></div></div>
                      <div className="col" style={{ gap: 8, fontSize: 13, marginBottom: 14 }}>
                        {[['Rôle', m.role], ['Système', m.osLabel], ['Adresse IP', <span key="ip" className="mono">{m.ip}</span>], ['Site', m.site], ['Zone', zones.find(z => z.id === m.zone)?.label ?? 'Hors zone'], ['Ressources', `${m.cores} vCPU · ${m.ramGb} Go`], ['État', <StatusLabel key="st" s={m.status} />]].map(([k, v], i) => (
                          <div className="row" key={i}><span className="faint">{k}</span><span style={{ marginLeft: 'auto', textAlign: 'right' }}>{v}</span></div>
                        ))}
                      </div>
                    </>}
                    {selZone && <div className="col" style={{ gap: 8, fontSize: 13, marginBottom: 6 }}>
                      <b style={{ fontSize: 15, color: selZone.color }}>{selZone.label}</b>
                      {[['Site', selZone.site ?? 'Plusieurs sites'], ['Réseaux', selZone.subnets.join(', ') || '—'], ['Raccordement', selZone.gateway === 'core' ? 'Cœur de réseau' : 'VPN site-à-site'], ['Machines', String(membersOf(selZone.id).length)]].map(([k, v]) => (
                        <div className="row" key={k}><span className="faint">{k}</span><span style={{ marginLeft: 'auto', textAlign: 'right', fontSize: 12.5 }}>{v}</span></div>))}
                      <div className="list">{assets.filter(a => a.zone === selZone.id).map(a => <button key={a.id} className="list-row" style={{ padding: '6px 0', width: '100%', textAlign: 'left' }} onClick={() => setSel(a.id)}><MachineAvatar m={a} size={22} badge={false} /><span style={{ fontSize: 12.5 }}>{a.name}</span><span className="mono faint" style={{ marginLeft: 'auto', fontSize: 11.5 }}>{a.ip}</span></button>)}</div>
                    </div>}
                    {selSpecial && <div style={{ marginBottom: 12 }}><b style={{ fontSize: 15 }}>{SPECIAL[selSpecial]!.label}</b><div className="faint" style={{ fontSize: 12 }}>{SPECIAL[selSpecial]!.sub}</div></div>}

                    {sel && (m || selSpecial) && <>
                      {changes && changes.id === sel && <div className="topo-changes">
                        {changes.added.map(x => <div key={'+' + x} className="row" style={{ gap: 6, color: 'var(--good)' }}><Plus size={13} />Nouvelle connexion : {x}</div>)}
                        {changes.removed.map(x => <div key={'-' + x} className="row" style={{ gap: 6, color: 'var(--crit-ink)' }}><X size={13} />Connexion supprimée : {x}</div>)}
                      </div>}
                      <div className="row" style={{ gap: 6, marginBottom: 6 }}><Link2 size={14} /><b style={{ fontSize: 13 }}>Connexions · {linksOf(sel).length}</b></div>
                      <div className="list" style={{ marginBottom: 12 }}>{linksOf(sel).map(l => { const other = l.a === sel ? l.b : l.a; return (
                        <button key={other} className="list-row" style={{ padding: '6px 0', width: '100%', textAlign: 'left' }} onClick={() => setSel(other)}>
                          <span className={`badge ${l.t === 'err' ? 'crit' : l.t === 'vpn' ? 'info' : ''}`}>{TYPE_LABEL[l.t]}</span><span style={{ fontSize: 12.5 }}>{nodeName(other)}</span>
                          <span className="faint" style={{ marginLeft: 'auto', fontSize: 11.5 }}>{l.a === sel ? 'dépend de lui' : 'amont'}</span>
                        </button>); })}</div>
                    </>}

                    {m && m.status !== 'offline' && <div className="col" style={{ gap: 10, marginBottom: 14 }}>
                      <Meter label="CPU" right={`${live.byId[m.id].cpu.toFixed(0)} %`} value={live.byId[m.id].cpu} />
                      <Meter label="RAM" right={`${live.byId[m.id].ram.toFixed(0)} %`} value={live.byId[m.id].ram} />
                    </div>}
                    {m && incOf(m).length > 0 && <div style={{ marginBottom: 14 }}>
                      <div className="row" style={{ gap: 6, marginBottom: 6, color: 'var(--crit-ink)' }}><Siren size={14} /><b style={{ fontSize: 13 }}>Incidents ouverts · {incOf(m).length}</b></div>
                      <div className="list">{incOf(m).map(i => (
                        <a key={i.id} className="list-row" style={{ padding: '6px 0', textDecoration: 'none', color: 'inherit' }} href="#incidents">
                          <span className={`badge ${i.level >= 12 ? 'crit' : 'warn'}`}>niv. {i.level}</span><span style={{ fontSize: 12.5 }}>{i.title.replace(` — ${i.host}`, '')}</span>
                          <span className="faint" style={{ marginLeft: 'auto', fontSize: 11.5, whiteSpace: 'nowrap' }}>{i.statusLabel}</span>
                        </a>))}</div>
                    </div>}
                    {m && <>
                      <div className="row" style={{ marginBottom: 10 }}><b style={{ fontSize: 13 }}>Score sécurité</b><b style={{ marginLeft: 'auto', fontSize: 18, color: scoreColor(m.score) }}>{m.score}/100</b></div>
                      <div className="list">
                        {findings.filter(f => f.assets.includes(m.origName)).map(f => <div className="list-row" key={f.id} style={{ padding: '7px 0' }}><SevBadge sev={f.sev} /><span style={{ fontSize: 12.5 }}>{f.title}</span></div>)}
                        {cves.filter(c => c.machines.includes(m.origName)).map(c => <div className="list-row" key={c.id} style={{ padding: '7px 0' }}><span className="badge crit">CVSS {c.cvss}</span><span className="mono" style={{ fontSize: 12 }}>{c.id}</span></div>)}
                      </div>
                    </>}
                  </Card>
                </div>
              )}
            </div>
          </div>
          <div className="legend" style={{ padding: '12px 6px 2px' }}>
            <span><i style={{ background: 'var(--accent)' }} />Lien LAN</span><span><i style={{ background: 'var(--s2)' }} />Lien WAN</span>
            <span><i style={{ background: 'var(--s7)' }} />Tunnel VPN</span><span><i style={{ background: 'var(--crit)' }} />Lien en erreur</span>
            <span className="faint">Le défilement va de l'équipement amont vers celui qui en dépend</span>
            <span><i style={{ background: 'var(--crit)', borderRadius: 4 }} />Incident ouvert</span>
            <span style={{ marginLeft: 'auto' }} className="faint">{nodeIds.length} nœuds · {zones.length} zones · {new Set(assets.map(a => a.site)).size} sites{DEMO ? ' · 1 cloud' : ''}</span>
          </div>
        </Card>
      </div>

      {editM && <MachineModal m={editM} assets={assets} zones={zones} onClose={() => setEditM(null)} onSave={next => saveMachine(editM, next)} />}
      {identity && <IdentityApply host={identity.m.name} platform={identity.m.agent?.platform ?? identity.m.os} agentId={identity.m.agent?.id ?? identity.m.id}
        from={{ name: identity.m.name, ip: identity.m.ip }} to={{ name: identity.next.name, ip: identity.next.ip }}
        onClose={() => setIdentity(null)}
        onLabelOnly={() => { const x = identity; setIdentity(null); commitMachine(x.m, x.next); }}
        onApplied={() => { const x = identity; commitMachine(x.m, x.next); }} />}
      {editZ && <ZoneModal z={editZ === 'new' ? null : editZ} zones={zones} members={editZ === 'new' ? 0 : membersOf(editZ.id).length} onClose={() => setEditZ(null)}
        onSave={(next, apply) => saveZone(editZ === 'new' ? null : editZ, next, apply)} onDelete={editZ === 'new' ? undefined : () => deleteZone(editZ)} />}
      {reset && <ResetModal canEdit={canEdit} onClose={() => setReset(false)} onReset={doReset} />}
    </>
  );
}

/* ------------------------------------------------------------------ Modale : machine */
function MachineModal({ m, assets, zones, onClose, onSave }: { m: Asset; assets: Asset[]; zones: ZoneDef[]; onClose: () => void; onSave: (n: { name: string; ip: string; site: string; zone: string | null }) => void }) {
  const [name, setName] = useState(m.name);
  const [ip, setIp] = useState(m.ip);
  const [zone, setZone] = useState<string>(m.zone ?? '');
  const [site, setSite] = useState(m.site);
  const z = zones.find(x => x.id === zone);
  const others = assets.filter(a => a.id !== m.id);
  const n = name.trim(), i = ip.trim(), s = site.trim();
  // Machine équipée d'un agent : le nom sera appliqué au système (minuscules ; 15 caractères sous Windows).
  const withAgent = DEMO ? !['firewall', 'nas'].includes(m.kind) : !!m.agent;
  const agentOs = withAgent ? (DEMO ? m.os : m.agent?.platform) : undefined;
  const maxLen = agentOs === 'windows' ? 15 : 63;
  const nameErr = !HOSTNAME_RE.test(n) || n.length > maxLen ? `Lettres, chiffres et tirets uniquement (${maxLen} caractères max.${agentOs === 'windows' ? ', limite de Windows' : ''})`
    : withAgent && n !== m.name && n !== n.toLowerCase() ? 'Minuscules uniquement : le nom sera appliqué au système de la machine' : others.some(a => a.name.toLowerCase() === n.toLowerCase()) ? 'Ce nom est déjà utilisé' : '';
  const ipErr = parseIPv4(i) === null ? 'Adresse IPv4 invalide (ex. 10.0.30.25)' : others.some(a => a.ip === i) ? 'Adresse déjà attribuée à une autre machine' : '';
  const siteErr = !SITE_RE.test(s) ? 'Nom de site invalide (2 à 40 caractères)' : '';
  const outOfZone = !ipErr && z && z.subnets.length > 0 && !z.subnets.some(c => inCidr(i, c));
  const suggest = () => { const f = z ? nextFreeIp(z.subnets, new Set(others.map(a => a.ip))) : null; if (f) setIp(f); };
  const sites = [...new Set([...assets.map(a => a.site), ...zones.flatMap(x => (x.site ? [x.site] : []))])];
  return (
    <Modal title={`Modifier « ${m.name} »`} icon={<IconTile color="var(--accent)"><Pencil size={16} /></IconTile>} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!!(nameErr || ipErr || siteErr)} onClick={() => onSave({ name: n, ip: i, site: s, zone: zone || null })}>Enregistrer</button></>}>
      <form onSubmit={e => e.preventDefault()} className="col" style={{ gap: 4 }}>
        <div className="field"><label htmlFor="tm-name">Nom d'hôte</label><input id="tm-name" className="input mono" value={name} onChange={e => setName(e.target.value)} maxLength={63} spellCheck={false} autoComplete="off" />{nameErr && <small className="field-err">{nameErr}</small>}</div>
        <div className="field"><label htmlFor="tm-zone">Zone / emplacement</label>
          <select id="tm-zone" className="input" value={zone} onChange={e => { setZone(e.target.value); const nz = zones.find(x => x.id === e.target.value); if (nz?.site) setSite(nz.site); }}>
            {zones.map(x => <option key={x.id} value={x.id}>{x.label}{x.site ? ` — ${x.site}` : ''}</option>)}
            <option value="">Hors zone</option>
          </select></div>
        <div className="field"><label htmlFor="tm-site">Site</label><input id="tm-site" className="input" list="tm-sites" value={site} onChange={e => setSite(e.target.value)} maxLength={40} autoComplete="off" />
          <datalist id="tm-sites">{sites.map(x => <option key={x} value={x} />)}</datalist>{siteErr && <small className="field-err">{siteErr}</small>}</div>
        <div className="field"><label htmlFor="tm-ip">Adresse IP</label>
          <div className="row" style={{ gap: 8 }}><input id="tm-ip" className="input mono" value={ip} onChange={e => setIp(e.target.value)} maxLength={15} spellCheck={false} autoComplete="off" inputMode="decimal" style={{ flex: 1 }} />
            {z && z.subnets.length > 0 && <button type="button" className="btn" onClick={suggest} title="Première adresse libre du réseau de la zone"><Wand2 size={14} />Proposer</button>}</div>
          {ipErr && <small className="field-err">{ipErr}</small>}
          {outOfZone && <small className="row" style={{ gap: 6, color: 'var(--warn-ink)', alignItems: 'flex-start' }}><AlertTriangle size={13} style={{ flex: 'none', marginTop: 2 }} />Adresse hors des réseaux de la zone ({z.subnets.join(', ')}) : changez-la si la machine a déménagé.</small>}
        </div>
        <p className="faint" style={{ fontSize: 12, margin: '6px 0 0' }}>{withAgent
          ? 'Nom et adresse IP : l’agent les change sur la machine elle-même (confirmation à l’étape suivante). Site et zone : enregistrés dans Sygnx. Tout est tracé dans le journal.'
          : 'Machine sans agent Sygnx : le nom et l’adresse ne changent que dans Sygnx (cartographie, inventaire, recherche). Tout est tracé dans le journal.'}</p>
      </form>
    </Modal>
  );
}

/* ------------------------------------------------------------------ Modale : zone */
function ZoneModal({ z, zones, members, onClose, onSave, onDelete }: { z: ZoneDef | null; zones: ZoneDef[]; members: number; onClose: () => void; onSave: (z: ZoneDef, applySite: boolean) => void; onDelete?: () => void }) {
  const [label, setLabel] = useState(z?.label ?? '');
  const [site, setSite] = useState(z?.site ?? '');
  const [subnets, setSubnets] = useState(z?.subnets.join(', ') ?? '');
  const [gateway, setGateway] = useState<Gateway>(z?.gateway ?? 'core');
  const [color, setColor] = useState(z?.color ?? ZONE_COLORS[zones.length % ZONE_COLORS.length]);
  const [apply, setApply] = useState(true);
  const [suffix] = useState(() => Math.random().toString(36).slice(2, 6));
  const l = label.trim(), s = site.trim();
  const list = subnets.split(/[,\s]+/).filter(Boolean);
  const bad = list.find(x => !parseCidr(x));
  const labelErr = !LABEL_RE.test(l) ? '2 à 40 caractères (lettres, chiffres, espaces, · / - & +)' : zones.some(x => x.id !== z?.id && x.label.toLowerCase() === l.toLowerCase()) ? 'Une zone porte déjà ce nom' : '';
  const siteErr = s && !SITE_RE.test(s) ? 'Nom de site invalide' : '';
  const netErr = list.length > 8 ? '8 réseaux maximum' : bad ? `Réseau invalide : ${bad} (format 10.30.0.0/24, préfixe /8 à /30)` : '';
  const id = z?.id ?? `${l.toLowerCase().normalize('NFD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30) || 'zone'}-${suffix}`;
  const save = () => onSave({ id, label: l, site: s || undefined, subnets: list.map(x => { const c = parseCidr(x)!; return `${ipToStr(c.net)}/${c.bits}`; }), gateway, color }, apply);
  return (
    <Modal title={z ? `Zone « ${z.label} »` : 'Nouvelle zone'} icon={<IconTile color={color}><Network size={16} /></IconTile>} onClose={onClose}
      footer={<>{onDelete && <button className="btn" style={{ marginRight: 'auto', color: 'var(--crit-ink)' }} disabled={members > 0} title={members ? 'Déplacez d\'abord les machines de la zone' : undefined} onClick={onDelete}><Trash2 size={14} />Supprimer</button>}
        <button className="btn" onClick={onClose}>Annuler</button>
        <button className="btn primary" disabled={!!(labelErr || siteErr || netErr)} onClick={save}>{z ? 'Enregistrer' : 'Créer la zone'}</button></>}>
      <form onSubmit={e => e.preventDefault()} className="col" style={{ gap: 4 }}>
        <div className="field"><label htmlFor="tz-label">Nom</label><input id="tz-label" className="input" value={label} onChange={e => setLabel(e.target.value)} maxLength={40} placeholder="ex. Datacenter Bordeaux" autoComplete="off" />{labelErr && label && <small className="field-err">{labelErr}</small>}</div>
        <div className="field"><label htmlFor="tz-site">Site (vide si la zone couvre plusieurs sites)</label><input id="tz-site" className="input" value={site} onChange={e => setSite(e.target.value)} maxLength={40} placeholder="ex. Bordeaux DC3" autoComplete="off" />{siteErr && <small className="field-err">{siteErr}</small>}
          {z && s && s !== z.site && members > 0 && <label className="row" style={{ gap: 8, fontSize: 12.5, marginTop: 4 }}><input type="checkbox" checked={apply} onChange={e => setApply(e.target.checked)} />Appliquer ce site aux {members} machine(s) de la zone</label>}</div>
        <div className="field"><label htmlFor="tz-net">Réseaux (CIDR, séparés par des virgules)</label><input id="tz-net" className="input mono" value={subnets} onChange={e => setSubnets(e.target.value)} placeholder="10.30.0.0/24" spellCheck={false} autoComplete="off" />{netErr && <small className="field-err">{netErr}</small>}</div>
        <div className="field"><label>Raccordement</label><Segmented value={gateway} onChange={setGateway} options={[{ v: 'core', l: 'Cœur de réseau (local)' }, { v: 'vpn', l: 'VPN site-à-site (distant)' }]} /></div>
        <div className="field"><label>Couleur</label><div className="row" style={{ gap: 8 }}>{ZONE_COLORS.map(c => <button type="button" key={c} className={`swatch ${color === c ? 'on' : ''}`} onClick={() => setColor(c)} aria-label={`Couleur ${ZONE_COLORS.indexOf(c) + 1}`} style={{ background: c }} />)}</div></div>
      </form>
    </Modal>
  );
}

function ResetModal({ canEdit, onClose, onReset }: { canEdit: boolean; onClose: () => void; onReset: (alsoData: boolean) => void }) {
  const [data, setData] = useState(false);
  return (
    <Modal title="Réinitialiser la cartographie" icon={<IconTile color="var(--warn)"><RotateCcw size={16} /></IconTile>} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" onClick={() => onReset(data)}><RotateCcw size={14} />Réinitialiser</button></>}>
      <p style={{ marginTop: 0 }}>Les zones et les machines reviennent à leur position et à leur taille de départ.</p>
      {canEdit && <label className="row" style={{ gap: 8, fontSize: 13 }}><input type="checkbox" checked={data} onChange={e => setData(e.target.checked)} />Annuler aussi les modifications de l'inventaire faites dans Sygnx (étiquettes, sites, zones créées). Les noms et adresses changés sur les machines restent en place.</label>}
      <p className="faint" style={{ fontSize: 12, marginBottom: 0 }}>L'opération est enregistrée dans le journal d'activité.</p>
    </Modal>
  );
}

function SpecialIcon({ k }: { k: 'internet' | 'switch' | 'aws' | 'vpn' }) {
  if (k === 'aws') return <BrandIcon name="aws" size={30} />;
  const map = { internet: [Globe, 'var(--s2)'], switch: [Network, 'var(--accent)'], vpn: [Router, 'var(--s7)'] } as const;
  const [I, c] = map[k];
  return <div className="icon-tile" style={{ width: 30, height: 30, borderRadius: 9, background: `color-mix(in srgb, ${c} 15%, transparent)`, color: c }}>{k === 'internet' ? <Cloud size={16} /> : <I size={16} />}</div>;
}
