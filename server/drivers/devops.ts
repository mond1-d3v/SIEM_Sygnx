// Pilotes à collecte par API — Forges de code : GitHub, GitLab.
import { getJson, o, a, s, t, iso, since, maxTs, base, ev, type Driver } from './common.ts';

export const github: Driver = {
  id: 'k11', mode: 'pull', what: 'Alertes de sécurité GitHub de l\'organisation (secrets exposés, dépendances vulnérables critiques) ; webhooks pour les événements en temps réel.',
  fields: [{ k: 'org', label: 'Organisation', type: 'text', required: true, placeholder: 'mon-entreprise' }, { k: 'token', label: 'Jeton (fine-grained, lecture)', type: 'secret', required: true, help: 'Droits d\'organisation : « Secret scanning alerts » et « Dependabot alerts » en lecture.' }, { k: 'api', label: 'API (GitHub Enterprise Server)', type: 'text', placeholder: 'https://api.github.com' }],
  steps: ['GitHub › Settings › Developer settings › Fine-grained tokens › Generate (propriétaire : l\'organisation).', 'Accès en lecture : Secret scanning alerts, Dependabot alerts.', 'Facultatif : Organisation › Settings › Webhooks › URL du webhook Sygnx (affichée après enregistrement) pour recevoir les événements en direct.'],
  docs: 'https://docs.github.com/rest/secret-scanning/secret-scanning',
  async pull(cfg, cursor) {
    const api = cfg.api ? base(cfg.api) : 'https://api.github.com'; const from = since(cursor, 24 * 30);
    const h = { authorization: `Bearer ${cfg.token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
    const org = encodeURIComponent(cfg.org);
    const [sec, dep] = await Promise.all([
      getJson(`${api}/orgs/${org}/secret-scanning/alerts?state=open&sort=created&direction=desc&per_page=100`, { headers: h }),
      getJson(`${api}/orgs/${org}/dependabot/alerts?state=open&severity=critical,high&sort=created&direction=desc&per_page=100`, { headers: h }),
    ]);
    const events = [
      ...a(sec).map(o).filter(e => t(e.created_at) > from).map(e => ev({ ts: t(e.created_at), host: s(o(e.repository).full_name) || cfg.org, source: 'github', msg: `Secret exposé (${s(e.secret_type_display_name) || s(e.secret_type)}) dans ${s(o(e.repository).full_name)}`, level: 12, rule: 'SX-GH-SECRET', mitre: 'T1552', fields: { repo: s(o(e.repository).full_name), url: s(e.html_url, 400) } })),
      ...a(dep).map(o).filter(e => t(e.created_at) > from).map(e => { const adv = o(e.security_advisory); return ev({ ts: t(e.created_at), host: s(o(e.repository).full_name) || cfg.org, source: 'github', msg: `Dépendance vulnérable ${s(o(o(e.dependency).package).name)} : ${s(adv.summary)} (${s(adv.cve_id) || s(adv.ghsa_id)})`, level: s(adv.severity) === 'critical' ? 10 : 8, rule: 'SX-GH-DEP', fields: { repo: s(o(e.repository).full_name), cve: s(adv.cve_id), url: s(e.html_url, 400) } }); }),
    ];
    return { events, cursor: maxTs(events, cursor) };
  },
  push(headers, body) {
    const e = o(body); const kind = s(headers['x-github-event']); const act = s(e.action); const repo = s(o(e.repository).full_name) || s(o(e.organization).login); const who = s(o(e.sender).login);
    const LV: Record<string, number> = { 'secret_scanning_alert:created': 12, 'repository:publicized': 10, 'branch_protection_rule:deleted': 10, 'deploy_key:created': 8, 'member:added': 6, 'organization:member_added': 6, 'repository:deleted': 8, 'code_scanning_alert:created': 8, 'dependabot_alert:created': 7, 'push:': o(e).forced ? 6 : 2 };
    if (kind === 'ping') return [ev({ ts: Date.now(), host: repo || 'github', source: 'github', msg: 'Webhook GitHub connecté (ping)', level: 2 })];
    const lv = LV[`${kind}:${act}`] ?? 3;
    return [ev({ ts: Date.now(), host: repo || 'github', source: 'github', msg: `GitHub ${kind}${act ? ` ${act}` : ''}${repo ? ` · ${repo}` : ''}${who ? ` · par ${who}` : ''}${kind === 'push' && e.forced ? ' (push forcé)' : ''}`, level: lv, rule: `SX-GH-${kind}`.slice(0, 40), fields: { user: who, repo, ref: s(e.ref) } })];
  },
};

export const gitlab: Driver = {
  id: 'k10', mode: 'pull', what: 'Événements d\'audit GitLab (connexions, droits, jetons, projets) ; webhooks et system hooks en temps réel.',
  fields: [{ k: 'url', label: 'Adresse GitLab', type: 'text', required: true, placeholder: 'https://gitlab.com ou https://gitlab.votre-domaine.fr' }, { k: 'token', label: 'Jeton d\'accès (read_api)', type: 'secret', required: true, help: 'Compte administrateur de l\'instance (événements d\'audit : offres Premium / Ultimate).' }],
  steps: ['GitLab › Préférences › Jetons d\'accès › portée read_api (compte administrateur pour l\'audit de l\'instance).', 'Facultatif : Admin › System Hooks (ou Projet › Webhooks) › URL et jeton secret affichés par Sygnx.'],
  docs: 'https://docs.gitlab.com/api/audit_events/',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const list = a(await getJson(`${base(cfg.url)}/api/v4/audit_events?created_after=${encodeURIComponent(iso(from + 1))}&per_page=100`, { headers: { 'private-token': cfg.token } }));
    const events = list.map(o).map(e => { const d = o(e.details); const what = s(d.custom_message) || s(d.change) || s(d.event_name) || 'événement d\'audit';
      const lv = /fail|block|token|admin|permission|access level|2fa|two.factor/i.test(what) ? 7 : 3;
      return ev({ ts: t(e.created_at), host: s(d.entity_path) || 'gitlab', source: 'gitlab', msg: `${what} — ${s(d.author_name)}`, level: lv, rule: `SX-GL-${lv}`, fields: { user: s(d.author_name), src_ip: s(d.ip_address), entity: s(e.entity_type) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
  push(headers, body) {
    const e = o(body); const kind = s(headers['x-gitlab-event']) || s(e.event_name) || s(e.object_kind);
    const lv = /user_add_to|member|access/i.test(s(e.event_name)) ? 6 : /pipeline/i.test(kind) && s(o(e.object_attributes).status) === 'failed' ? 4 : 3;
    const proj = s(o(e.project).path_with_namespace) || s(e.path_with_namespace);
    return [ev({ ts: Date.now(), host: proj || 'gitlab', source: 'gitlab', msg: `GitLab ${kind}${proj ? ` · ${proj}` : ''}${s(e.user_name) ? ` · ${s(e.user_name)}` : ''}`, level: lv, rule: `SX-GL-HOOK-${lv}`, fields: { user: s(e.user_username) || s(e.user_name), project: proj } })];
  },
};
