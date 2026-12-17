// Pilotes à collecte par API — Virtualisation et vulnérabilités : Proxmox, Nutanix, Tenable, Qualys.
import { call, getJson, basic, o, a, s, t, iso, since, maxTs, host, base, ev, type NormEvent, type Driver } from './common.ts';

export const proxmox: Driver = {
  id: 'k2', mode: 'pull', what: 'Tâches du cluster Proxmox VE : sauvegardes (vzdump) en échec, suppressions et migrations de VM, actions des administrateurs.',
  fields: [{ k: 'url', label: 'Adresse Proxmox', type: 'text', required: true, placeholder: 'https://pve.local:8006' }, { k: 'tokenId', label: 'ID du jeton', type: 'text', required: true, placeholder: 'sygnx@pve!lecture' }, { k: 'secret', label: 'Secret du jeton', type: 'secret', required: true }, { k: 'pin', label: 'Empreinte SHA-256 du certificat (si auto-signé)', type: 'text', help: 'Datacenter › nœud › Système › Certificats › pve-ssl.pem › Empreinte.' }],
  steps: ['Datacenter › Permissions › Utilisateurs : créez « sygnx@pve ».', 'Datacenter › Permissions › Jetons d\'API : ajoutez un jeton, décochez « Séparation des privilèges ».', 'Permissions › Ajouter › Permission utilisateur : chemin « / », rôle PVEAuditor.', 'Certificat auto-signé : copiez son empreinte SHA-256 pour que Sygnx l\'accepte, et uniquement lui.'],
  docs: 'https://pve.proxmox.com/pve-docs/api-viewer/#/cluster/tasks',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const j = o(await getJson(`${base(cfg.url)}/api2/json/cluster/tasks`, { headers: { authorization: `PVEAPIToken=${cfg.tokenId}=${cfg.secret}` }, pin: cfg.pin }));
    const events = a(j.data).map(o).filter(e => Number(e.starttime) * 1000 > from && e.endtime).map(e => { const type = s(e.type); const ok = s(e.status) === 'OK';
      const lv = !ok && type === 'vzdump' ? 9 : !ok ? 5 : /qmdestroy|vzdestroy/.test(type) ? 7 : 2;
      return ev({ ts: Number(e.starttime) * 1000, host: s(e.node) || 'proxmox', source: 'proxmox', msg: `Tâche ${type}${s(e.id) ? ` (${s(e.id)})` : ''} par ${s(e.user)} : ${ok ? 'terminée' : `échec — ${s(e.status)}`}`, level: lv, rule: `SX-PVE-${lv}`, fields: { user: s(e.user), task: type, vmid: s(e.id) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const nutanix: Driver = {
  id: 'k26', mode: 'pull', what: 'Alertes Nutanix Prism : pannes matérielles, disques, réplication, protection des données.',
  fields: [{ k: 'url', label: 'Adresse Prism', type: 'text', required: true, placeholder: 'https://prism.local:9440' }, { k: 'user', label: 'Utilisateur (lecture seule)', type: 'text', required: true }, { k: 'password', label: 'Mot de passe', type: 'secret', required: true }, { k: 'pin', label: 'Empreinte SHA-256 du certificat (si auto-signé)', type: 'text' }],
  steps: ['Prism › Settings › Local User Management : créez un utilisateur avec le rôle « Viewer ».', 'Renseignez l\'adresse du cluster (port 9440).'],
  docs: 'https://www.nutanix.dev/api_references/prism-v2-0/',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const j = o(await getJson(`${base(cfg.url)}/PrismGateway/services/rest/v2.0/alerts/?start_time_in_usecs=${(from + 1) * 1000}&count=200`, { headers: { authorization: basic(cfg.user, cfg.password) }, pin: cfg.pin }));
    const events = a(j.entities).map(o).map(e => { const sev = s(e.severity); const lv = sev === 'kCritical' ? 12 : sev === 'kWarning' ? 7 : 3;
      return ev({ ts: Number(e.created_time_stamp_in_usecs) / 1000, host: s(o(a(e.affected_entities)[0]).entity_name) || 'nutanix', source: 'nutanix', msg: s(e.alert_title) || s(e.message), level: lv, rule: `SX-NTNX-${lv}`, fields: { alert_type: s(e.alert_type_uuid) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const tenable: Driver = {
  id: 'k36', mode: 'pull', what: 'Vulnérabilités critiques et élevées détectées par Tenable Vulnerability Management (nouvelles vulnérabilités sur le parc).',
  fields: [{ k: 'accessKey', label: 'Access key', type: 'text', required: true }, { k: 'secretKey', label: 'Secret key', type: 'secret', required: true }],
  steps: ['Tenable › Settings › My Account › API Keys › Generate (compte de service en lecture recommandé).'],
  docs: 'https://developer.tenable.com/reference/workbenches-vulnerabilities',
  async pull(cfg, cursor) {
    const seen = new Set((cursor ?? '').split(',').filter(Boolean));
    const j = o(await getJson('https://cloud.tenable.com/workbenches/vulnerabilities?date_range=30&filter.0.filter=severity&filter.0.quality=gte&filter.0.value=High', { headers: { 'x-apikeys': `accessKey=${cfg.accessKey};secretKey=${cfg.secretKey}` } }));
    const fresh = a(j.vulnerabilities).map(o).filter(v => !seen.has(s(v.plugin_id)));
    const events = fresh.map(v => { const sev = Number(v.severity); return ev({ ts: Date.now(), host: 'tenable', source: 'tenable', msg: `${s(v.plugin_name)} — ${s(v.count)} actif(s) concerné(s)`, level: sev >= 4 ? 11 : 8, rule: `SX-TEN-${sev >= 4 ? 'CRIT' : 'HIGH'}`, fields: { plugin: s(v.plugin_id), family: s(v.plugin_family), vpr: s(v.vpr_score) } }); });
    for (const v of fresh) seen.add(s(v.plugin_id));
    return { events, cursor: [...seen].slice(-5000).join(',') };
  },
};

export const qualys: Driver = {
  id: 'k37', mode: 'pull', what: 'Détections Qualys VMDR de gravité 4 et 5 (nouvelles ou réouvertes) par machine.',
  fields: [{ k: 'platform', label: 'Plateforme API', type: 'text', required: true, placeholder: 'qualysapi.qualys.eu' }, { k: 'user', label: 'Utilisateur API', type: 'text', required: true }, { k: 'password', label: 'Mot de passe', type: 'secret', required: true }],
  steps: ['Qualys › Users › New User : rôle « Reader » avec l\'accès API activé.', 'L\'adresse de votre plateforme API figure dans Help › About (ex. qualysapi.qualys.eu).'],
  docs: 'https://docs.qualys.com/en/vm/api/assets/host_lists/host_list_detection.htm',
  async pull(cfg, cursor) {
    const r = await call(`https://${host(cfg.platform)}/api/2.0/fo/asset/host/vm/detection/?action=list&status=New,Re-Opened&severities=4-5&show_results=0&truncation_limit=200&detection_updated_since=${encodeURIComponent(iso(since(cursor)).replace(/\.\d{3}Z$/, 'Z'))}`, { headers: { authorization: basic(cfg.user, cfg.password), 'x-requested-with': 'Sygnx' } });
    const tag = (x: string, n: string) => (new RegExp(`<${n}>(?:<!\\[CDATA\\[)?([\\s\\S]*?)(?:\\]\\]>)?</${n}>`).exec(x)?.[1] ?? '').trim();
    const events: NormEvent[] = [];
    for (const h of r.text.match(/<HOST>[\s\S]*?<\/HOST>/g) ?? []) {
      const ip = tag(h, 'IP'); const dns = tag(h, 'DNS');
      for (const d of h.match(/<DETECTION>[\s\S]*?<\/DETECTION>/g) ?? []) {
        const sev = Number(tag(d, 'SEVERITY'));
        events.push(ev({ ts: t(tag(d, 'LAST_FOUND_DATETIME')), host: dns || ip || 'qualys', source: 'qualys', msg: `Vulnérabilité QID ${tag(d, 'QID')} (gravité ${sev}) — ${tag(d, 'STATUS')}`, level: sev >= 5 ? 11 : 8, rule: `SX-QLS-${sev}`, fields: { qid: tag(d, 'QID'), ip, port: tag(d, 'PORT') } }));
      }
    }
    return { events, cursor: maxTs(events, cursor) };
  },
};
