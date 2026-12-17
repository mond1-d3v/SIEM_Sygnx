// Pilotes d'action : création de tickets et d'incidents d'astreinte à partir des alertes.
import { call, getJson, basic, o, s, iso, host, base, type FieldSpec, type Alert, type Driver } from './common.ts';

const SEV_PD = (l: number) => (l >= 12 ? 'critical' : l >= 9 ? 'error' : l >= 6 ? 'warning' : 'info');
const summary = (x: Alert) => `[Sygnx N${x.level}] ${x.msg.slice(0, 180)} — ${x.host}`;
const details = (x: Alert, c: string) => `Machine : ${x.host}\nSource : ${x.source}\nRègle : ${x.rule}${x.mitre ? ` · MITRE ${x.mitre}` : ''}\nNiveau : ${x.level}/15\nDate : ${new Date(x.at).toLocaleString('fr-FR', { timeZone: 'Europe/Paris' })}\n\n${x.msg}\n\nConsole : ${c}`;
const MIN: FieldSpec = { k: 'minLevel', label: 'Niveau minimal transmis', type: 'select', required: true, options: [['12', 'Critique (12 et plus)'], ['10', 'Élevé (10 et plus)'], ['7', 'Moyen (7 et plus)']] };
export const ACTIONS: Driver[] = [
  { id: 'k45', mode: 'action', what: 'Crée un ticket Jira pour chaque nouvelle alerte au-dessus du seuil (regroupement : une seule fois par règle et par machine sur 1 h).',
    fields: [{ k: 'url', label: 'Adresse Jira', type: 'text', required: true, placeholder: 'https://votre-site.atlassian.net' }, { k: 'email', label: 'E-mail du compte', type: 'text', required: true }, { k: 'token', label: 'Jeton d\'API', type: 'secret', required: true }, { k: 'project', label: 'Clé du projet', type: 'text', required: true, placeholder: 'SEC' }, { k: 'issueType', label: 'Type de ticket', type: 'text', placeholder: 'Task' }, MIN],
    steps: ['id.atlassian.com › Sécurité › Jetons d\'API › Créer un jeton.', 'Le compte doit pouvoir créer des tickets dans le projet choisi.'], docs: 'https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-post',
    action: {
      async test(cfg) { const j = o(await getJson(`${base(cfg.url)}/rest/api/3/myself`, { headers: { authorization: basic(cfg.email, cfg.token) } })); return `Connecté en tant que ${s(j.displayName) || s(j.emailAddress)}`; },
      async send(cfg, x, c) {
        const body = { fields: { project: { key: cfg.project }, summary: summary(x).slice(0, 250), issuetype: { name: cfg.issueType || 'Task' }, labels: ['sygnx', `niveau-${x.level}`], description: { type: 'doc', version: 1, content: details(x, c).split('\n').map(l => ({ type: 'paragraph', content: l ? [{ type: 'text', text: l }] : [] })) } } };
        const j = o(await getJson(`${base(cfg.url)}/rest/api/3/issue`, { method: 'POST', headers: { authorization: basic(cfg.email, cfg.token), 'content-type': 'application/json' }, body: JSON.stringify(body) }));
        return s(j.key);
      },
    } },
  { id: 'k46', mode: 'action', what: 'Ouvre un incident ServiceNow (table incident) pour chaque nouvelle alerte au-dessus du seuil, avec urgence et impact calculés.',
    fields: [{ k: 'url', label: 'Instance', type: 'text', required: true, placeholder: 'https://votre-instance.service-now.com' }, { k: 'user', label: 'Utilisateur d\'intégration', type: 'text', required: true }, { k: 'password', label: 'Mot de passe', type: 'secret', required: true }, MIN],
    steps: ['ServiceNow › Utilisateurs : créez « sygnx.integration » (Web service access only) avec le rôle itil.', 'Renseignez l\'adresse de l\'instance et ses identifiants.'], docs: 'https://www.servicenow.com/docs/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/c_TableAPI.html',
    action: {
      async test(cfg) { await getJson(`${base(cfg.url)}/api/now/table/incident?sysparm_limit=1&sysparm_fields=number`, { headers: { authorization: basic(cfg.user, cfg.password) } }); return 'Accès à la table incident vérifié'; },
      async send(cfg, x, c) {
        const u = x.level >= 12 ? '1' : x.level >= 9 ? '2' : '3';
        const j = o(await getJson(`${base(cfg.url)}/api/now/table/incident`, { method: 'POST', headers: { authorization: basic(cfg.user, cfg.password), 'content-type': 'application/json' }, body: JSON.stringify({ short_description: summary(x).slice(0, 160), description: details(x, c), urgency: u, impact: u, category: 'security' }) }));
        return s(o(j.result).number);
      },
    } },
  { id: 'k47', mode: 'action', what: 'Crée un ticket Zendesk pour chaque nouvelle alerte au-dessus du seuil (priorité selon le niveau, étiquette « sygnx »).',
    fields: [{ k: 'subdomain', label: 'Sous-domaine', type: 'text', required: true, placeholder: 'votre-societe' }, { k: 'email', label: 'E-mail de l\'agent', type: 'text', required: true }, { k: 'token', label: 'Jeton d\'API', type: 'secret', required: true }, MIN],
    steps: ['Zendesk › Centre d\'administration › Applications et intégrations › API Zendesk : activez l\'accès par jeton et ajoutez un jeton.'], docs: 'https://developer.zendesk.com/api-reference/ticketing/tickets/tickets/#create-ticket',
    action: {
      async test(cfg) { const j = o(await getJson(`https://${host(cfg.subdomain.includes('.') ? cfg.subdomain : `${cfg.subdomain}.zendesk.com`)}/api/v2/users/me.json`, { headers: { authorization: basic(`${cfg.email}/token`, cfg.token) } })); return `Connecté en tant que ${s(o(j.user).name)}`; },
      async send(cfg, x, c) {
        const d = host(cfg.subdomain.includes('.') ? cfg.subdomain : `${cfg.subdomain}.zendesk.com`);
        const j = o(await getJson(`https://${d}/api/v2/tickets.json`, { method: 'POST', headers: { authorization: basic(`${cfg.email}/token`, cfg.token), 'content-type': 'application/json' }, body: JSON.stringify({ ticket: { subject: summary(x).slice(0, 250), comment: { body: details(x, c) }, priority: x.level >= 12 ? 'urgent' : x.level >= 9 ? 'high' : 'normal', tags: ['sygnx', 'securite'] } }) }));
        return `#${s(o(j.ticket).id)}`;
      },
    } },
  { id: 'k48', mode: 'action', what: 'Déclenche un incident PagerDuty (Events API v2) pour réveiller l\'astreinte ; une même alerte sur une même machine est regroupée.',
    fields: [{ k: 'routingKey', label: 'Clé d\'intégration (Events API v2)', type: 'secret', required: true }, MIN],
    steps: ['PagerDuty › Services › votre service › Integrations › Add integration › Events API V2.', 'Copiez la « Integration Key ».'], docs: 'https://developer.pagerduty.com/docs/events-api-v2/trigger-events/',
    action: {
      async test(cfg) {
        const dedup = `sygnx-test-${Date.now()}`;
        await call('https://events.pagerduty.com/v2/enqueue', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ routing_key: cfg.routingKey, event_action: 'trigger', dedup_key: dedup, payload: { summary: 'Sygnx — message de test (résolu automatiquement)', source: 'sygnx', severity: 'info' } }) });
        await call('https://events.pagerduty.com/v2/enqueue', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ routing_key: cfg.routingKey, event_action: 'resolve', dedup_key: dedup }) });
        return 'Incident de test créé puis résolu';
      },
      async send(cfg, x, c) {
        const j = o(await getJson('https://events.pagerduty.com/v2/enqueue', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ routing_key: cfg.routingKey, event_action: 'trigger', dedup_key: `sygnx-${x.rule}-${x.host}`.slice(0, 255), client: 'Sygnx', client_url: c, payload: { summary: summary(x).slice(0, 1000), source: x.host, severity: SEV_PD(x.level), timestamp: iso(x.at), component: x.source, class: x.rule, custom_details: { niveau: x.level, mitre: x.mitre, message: x.msg } } }) }));
        return s(j.dedup_key);
      },
    } },
  { id: 'k49', mode: 'action', what: 'Crée une alerte Opsgenie (priorité P1 à P4 selon le niveau) ; une même alerte sur une même machine est regroupée par alias.',
    fields: [{ k: 'apiKey', label: 'Clé d\'API de l\'intégration', type: 'secret', required: true }, { k: 'region', label: 'Région', type: 'select', required: true, options: [['eu', 'Europe (api.eu.opsgenie.com)'], ['us', 'États-Unis (api.opsgenie.com)']] }, MIN],
    steps: ['Opsgenie › Teams › votre équipe › Integrations › Add integration › API.', 'Copiez la clé d\'API de l\'intégration.'], docs: 'https://docs.opsgenie.com/docs/alert-api',
    action: {
      async test(cfg) {
        const b = cfg.region === 'us' ? 'https://api.opsgenie.com' : 'https://api.eu.opsgenie.com'; const alias = `sygnx-test-${Date.now()}`;
        const h = { authorization: `GenieKey ${cfg.apiKey}`, 'content-type': 'application/json' };
        await call(`${b}/v2/alerts`, { method: 'POST', headers: h, body: JSON.stringify({ message: 'Sygnx — message de test (fermé automatiquement)', alias, priority: 'P5', source: 'Sygnx' }) });
        await new Promise(r => setTimeout(r, 1500));
        await call(`${b}/v2/alerts/${alias}/close?identifierType=alias`, { method: 'POST', headers: h, body: JSON.stringify({ source: 'Sygnx' }) }).catch(() => undefined);
        return 'Alerte de test créée puis fermée';
      },
      async send(cfg, x, c) {
        const b = cfg.region === 'us' ? 'https://api.opsgenie.com' : 'https://api.eu.opsgenie.com';
        const j = o(await getJson(`${b}/v2/alerts`, { method: 'POST', headers: { authorization: `GenieKey ${cfg.apiKey}`, 'content-type': 'application/json' }, body: JSON.stringify({ message: summary(x).slice(0, 130), alias: `sygnx-${x.rule}-${x.host}`.slice(0, 512), description: details(x, c).slice(0, 15000), priority: x.level >= 12 ? 'P1' : x.level >= 10 ? 'P2' : x.level >= 7 ? 'P3' : 'P4', source: 'Sygnx', tags: ['sygnx', x.source], entity: x.host }) }));
        return s(j.requestId);
      },
    } },
];
