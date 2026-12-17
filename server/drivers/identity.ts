// Pilotes à collecte par API — Identité et accès : Okta, Microsoft 365, Bitwarden, Auth0, Keycloak, JumpCloud.
import { getJson, form, o, a, s, t, iso, since, maxTs, host, base, ev, oauth, MS_FIELDS, graphList, type Driver } from './common.ts';

export const okta: Driver = {
  id: 'k8', mode: 'pull', what: 'Journal système Okta : connexions réussies et échouées, MFA, verrouillages, changements de droits, menaces détectées.',
  fields: [{ k: 'domain', label: 'Domaine Okta', type: 'text', required: true, placeholder: 'votre-org.okta.com' }, { k: 'token', label: 'Jeton d\'API (lecture seule)', type: 'secret', required: true }],
  steps: ['Okta Admin › Security › API › Tokens › Create Token (compte administrateur en lecture seule recommandé : « Read-only Administrator »).', 'Copiez le jeton et le domaine de votre organisation.', 'Sygnx lit /api/v1/logs toutes les 5 minutes.'],
  docs: 'https://developer.okta.com/docs/reference/api/system-log/',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const j = a(await getJson(`https://${host(cfg.domain)}/api/v1/logs?since=${encodeURIComponent(iso(from + 1))}&sortOrder=ASCENDING&limit=500`, { headers: { authorization: `SSWS ${cfg.token}` } }));
    const events = j.map(x => {
      const e = o(x); const type = s(e.eventType); const fail = s(o(e.outcome).result) === 'FAILURE' || s(o(e.outcome).result) === 'DENY';
      const lv = /user\.account\.lock/.test(type) ? 9 : /security\.threat\.detected|attack_protection/.test(type) ? 12 : /privilege\.grant|group\.user_membership\.add.*admin/i.test(type) ? 12 : /api_token\.create|policy\..*\.(update|delete)/.test(type) ? 8 : fail ? 5 : 3;
      return ev({ ts: t(e.published), host: s(o(e.client).ipAddress) || 'okta', source: 'okta', msg: `${s(e.displayMessage)} — ${s(o(e.actor).alternateId)}${fail ? ` (${s(o(e.outcome).reason) || 'échec'})` : ''}`, level: lv, rule: `SX-OKTA-${lv}`, mitre: lv === 5 ? 'T1110' : lv === 12 ? 'T1098' : undefined,
        fields: { user: s(o(e.actor).alternateId), src_ip: s(o(e.client).ipAddress), event: type, outcome: s(o(e.outcome).result), country: s(o(o(o(e.client).geographicalContext)).country) } });
    });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const m365: Driver = {
  id: 'k13', mode: 'pull', what: 'Microsoft Entra ID / Microsoft 365 : connexions (échecs, risque), journaux d\'audit de l\'annuaire (rôles, comptes, applications).',
  fields: MS_FIELDS,
  steps: ['Entra › Inscriptions d\'applications › Nouvelle inscription (« Sygnx »).', 'Autorisations d\'API › Microsoft Graph › Autorisations d\'application : AuditLog.Read.All et Directory.Read.All, puis « Accorder le consentement administrateur ».', 'Certificats & secrets › Nouveau secret client. Copiez l\'ID du locataire, l\'ID de l\'application et le secret.', 'Les journaux de connexion exigent une licence Entra ID P1 ou P2.'],
  docs: 'https://learn.microsoft.com/graph/api/signin-list',
  async pull(cfg, cursor) {
    const from = iso(since(cursor) + 1);
    const [signins, audits] = await Promise.all([
      graphList(cfg, `/auditLogs/signIns?$filter=createdDateTime gt ${from}&$top=200`),
      graphList(cfg, `/auditLogs/directoryAudits?$filter=activityDateTime gt ${from}&$top=200`),
    ]);
    const events = [
      ...signins.map(x => { const e = o(x); const code = Number(o(e.status).errorCode) || 0; const risk = s(e.riskLevelAggregated);
        const lv = risk === 'high' ? 12 : risk === 'medium' ? 9 : code ? 5 : 3;
        return ev({ ts: t(e.createdDateTime), host: s(e.ipAddress) || 'entra', source: 'entra', msg: `Connexion ${code ? 'échouée' : 'réussie'} : ${s(e.userPrincipalName)} → ${s(e.appDisplayName)}${code ? ` (${s(o(e.status).failureReason)})` : ''}${risk && risk !== 'none' ? ` · risque ${risk}` : ''}`, level: lv, rule: `SX-ENTRA-SIGNIN-${lv}`, mitre: code ? 'T1110' : risk === 'high' ? 'T1078' : undefined,
          fields: { user: s(e.userPrincipalName), src_ip: s(e.ipAddress), app: s(e.appDisplayName), country: s(o(e.location).countryOrRegion), error: code ? String(code) : undefined } }); }),
      ...audits.map(x => { const e = o(x); const act = s(e.activityDisplayName); const by = s(o(o(e.initiatedBy).user).userPrincipalName) || s(o(o(e.initiatedBy).app).displayName);
        const lv = /role|admin|consent|credential|password reset|add owner/i.test(act) ? 10 : s(e.result) === 'failure' ? 6 : 3;
        return ev({ ts: t(e.activityDateTime), host: 'entra', source: 'entra-audit', msg: `${act} par ${by || 'système'}${a(e.targetResources).length ? ` sur ${s(o(a(e.targetResources)[0]).displayName) || s(o(a(e.targetResources)[0]).userPrincipalName)}` : ''}`, level: lv, rule: `SX-ENTRA-AUDIT-${lv}`, mitre: lv === 10 ? 'T1098' : undefined, fields: { user: by, category: s(e.category), result: s(e.result) } }); }),
    ];
    return { events, cursor: maxTs(events, cursor) };
  },
};

const BW_EVENTS: Record<number, [string, number]> = {
  1000: ['Connexion', 3], 1001: ['Mot de passe maître modifié', 5], 1002: ['2FA activée', 3], 1003: ['2FA désactivée', 9], 1004: ['Récupération 2FA utilisée', 8],
  1005: ['Échec de connexion (mot de passe)', 5], 1006: ['Échec de connexion (2FA)', 6], 1007: ['Export du coffre', 9], 1100: ['Élément créé', 2], 1102: ['Élément supprimé', 3],
  1107: ['Mot de passe d\'un élément consulté', 3], 1114: ['Élément exporté', 6], 1500: ['Membre invité', 4], 1503: ['Membre supprimé', 5], 1504: ['Rôle d\'un membre modifié', 8],
  1600: ['Paramètres de l\'organisation modifiés', 6], 1601: ['Coffre de l\'organisation exporté', 10], 1700: ['Politique modifiée', 7],
};
export const bitwarden: Driver = {
  id: 'k17', mode: 'pull', what: 'Journal d\'événements Bitwarden (organisation) : échecs de connexion, 2FA désactivée, exports du coffre, changements de rôles et de politiques.',
  fields: [{ k: 'region', label: 'Région', type: 'select', required: true, options: [['eu', 'Europe (bitwarden.eu)'], ['us', 'États-Unis (bitwarden.com)']] }, { k: 'clientId', label: 'client_id (organization.…)', type: 'text', required: true }, { k: 'clientSecret', label: 'client_secret', type: 'secret', required: true }],
  steps: ['Bitwarden › Console d\'administration › Paramètres › Informations de l\'organisation › Afficher la clé d\'API.', 'Copiez client_id et client_secret (offre Teams ou Enterprise).'],
  docs: 'https://bitwarden.com/help/public-api/',
  async pull(cfg, cursor) {
    const d = cfg.region === 'us' ? 'bitwarden.com' : 'bitwarden.eu';
    const tok = await oauth(`bw:${cfg.clientId}`, `https://identity.${d}/connect/token`, form({ grant_type: 'client_credentials', scope: 'api.organization', client_id: cfg.clientId, client_secret: cfg.clientSecret }));
    let url = `https://api.${d}/public/events?start=${encodeURIComponent(iso(since(cursor) + 1))}&end=${encodeURIComponent(iso(Date.now()))}`; const list: unknown[] = [];
    for (let i = 0; i < 5; i++) { const j = o(await getJson(url, { headers: { authorization: `Bearer ${tok}` } })); list.push(...a(j.data)); const ct = s(j.continuationToken, 2000); if (!ct) break; url += `&continuationToken=${encodeURIComponent(ct)}`; }
    const events = list.map(o).map(e => { const [label, lv] = BW_EVENTS[Number(e.type)] ?? [`Événement ${s(e.type)}`, 3];
      return ev({ ts: t(e.date), host: s(e.ipAddress) || 'bitwarden', source: 'bitwarden', msg: `${label}${s(e.actingUserId) ? ` (utilisateur ${s(e.actingUserId).slice(0, 8)})` : ''}`, level: lv, rule: `SX-BW-${s(e.type)}`, mitre: lv >= 9 ? 'T1555' : undefined, fields: { src_ip: s(e.ipAddress), member: s(e.memberId), user_id: s(e.actingUserId) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

const AUTH0: Record<string, [string, number]> = { f: ['Échec de connexion', 5], fp: ['Mauvais mot de passe', 5], fu: ['Utilisateur inconnu', 5], limit_wc: ['IP bloquée (trop d\'échecs)', 9], limit_mu: ['IP bloquée (plusieurs comptes)', 9], pwd_leak: ['Mot de passe divulgué détecté', 12], signup_pwd_leak: ['Inscription avec mot de passe divulgué', 8], fco: ['Origine non autorisée', 6], gd_auth_failed: ['Échec MFA', 6], s: ['Connexion réussie', 2], sapi: ['Opération d\'API de gestion', 4], fapi: ['Échec d\'API de gestion', 6] };
export const auth0: Driver = {
  id: 'k15', mode: 'pull', what: 'Journaux Auth0 : échecs de connexion, IP bloquées, mots de passe divulgués, échecs MFA, opérations d\'administration.',
  fields: [{ k: 'domain', label: 'Domaine du locataire', type: 'text', required: true, placeholder: 'votre-tenant.eu.auth0.com' }, { k: 'clientId', label: 'Client ID (Machine to Machine)', type: 'text', required: true }, { k: 'clientSecret', label: 'Client secret', type: 'secret', required: true }],
  steps: ['Auth0 › Applications › Create Application › Machine to Machine, autorisée sur « Auth0 Management API » avec la portée read:logs.', 'Copiez le domaine, le Client ID et le secret.'],
  docs: 'https://auth0.com/docs/api/management/v2/logs/get-logs',
  async pull(cfg, cursor) {
    const d = host(cfg.domain);
    const tok = await oauth(`a0:${d}:${cfg.clientId}`, `https://${d}/oauth/token`, form({ grant_type: 'client_credentials', client_id: cfg.clientId, client_secret: cfg.clientSecret, audience: `https://${d}/api/v2/` }));
    const url = cursor && !/^\d+$/.test(cursor) ? `https://${d}/api/v2/logs?from=${encodeURIComponent(cursor)}&take=100` : `https://${d}/api/v2/logs?per_page=100&sort=date:-1`;
    const list = a(await getJson(url, { headers: { authorization: `Bearer ${tok}` } })).map(o);
    const events = list.map(e => { const [label, lv] = AUTH0[s(e.type)] ?? [s(e.description) || `Événement ${s(e.type)}`, 3];
      return ev({ ts: t(e.date), host: s(e.ip) || 'auth0', source: 'auth0', msg: `${label} — ${s(e.user_name) || s(e.client_name)}${s(e.description) && s(e.description) !== label ? ` (${s(e.description)})` : ''}`, level: lv, rule: `SX-A0-${s(e.type)}`, mitre: lv >= 5 && lv < 9 ? 'T1110' : undefined, fields: { user: s(e.user_name), src_ip: s(e.ip), app: s(e.client_name) } }); });
    const ids = list.map(e => s(e.log_id, 100)).filter(Boolean).sort();
    return { events, cursor: ids.length ? ids[ids.length - 1] : cursor };
  },
};

export const keycloak: Driver = {
  id: 'k14', mode: 'pull', what: 'Événements Keycloak d\'un royaume : connexions, échecs, réinitialisations, et événements d\'administration.',
  fields: [{ k: 'url', label: 'Adresse Keycloak', type: 'text', required: true, placeholder: 'https://sso.votre-domaine.fr' }, { k: 'realm', label: 'Royaume (realm)', type: 'text', required: true }, { k: 'clientId', label: 'Client ID', type: 'text', required: true }, { k: 'clientSecret', label: 'Secret client', type: 'secret', required: true }, { k: 'pin', label: 'Empreinte SHA-256 du certificat (si auto-signé)', type: 'text', help: 'Laisser vide si le certificat est délivré par une autorité reconnue.' }],
  steps: ['Royaume › Realm settings › Events : activez « Save events » et « Save admin events ».', 'Clients › Create client « sygnx » : Client authentication ON, Service accounts roles ON.', 'Onglet Service account roles : ajoutez realm-management › view-events.', 'Copiez le secret (onglet Credentials).'],
  docs: 'https://www.keycloak.org/docs-api/latest/rest-api/index.html#_realms_admin',
  async pull(cfg, cursor) {
    const b = base(cfg.url); const realm = encodeURIComponent(cfg.realm); const from = since(cursor);
    const tok = await oauth(`kc:${b}:${realm}:${cfg.clientId}`, `${b}/realms/${realm}/protocol/openid-connect/token`, form({ grant_type: 'client_credentials', client_id: cfg.clientId, client_secret: cfg.clientSecret }));
    const h = { headers: { authorization: `Bearer ${tok}` }, pin: cfg.pin };
    const day = iso(from).slice(0, 10);
    const [user, admin] = await Promise.all([getJson(`${b}/admin/realms/${realm}/events?dateFrom=${day}&max=500`, h), getJson(`${b}/admin/realms/${realm}/admin-events?dateFrom=${day}&max=200`, h)]);
    const events = [
      ...a(user).map(o).filter(e => Number(e.time) > from).map(e => { const type = s(e.type); const lv = /ERROR/.test(type) ? 5 : /RESET_PASSWORD|UPDATE_TOTP|REMOVE_TOTP/.test(type) ? 6 : 2;
        return ev({ ts: Number(e.time), host: s(e.ipAddress) || 'keycloak', source: 'keycloak', msg: `${type}${s(e.error) ? ` (${s(e.error)})` : ''} — ${s(o(e.details).username) || s(e.userId)}`, level: lv, rule: `SX-KC-${type}`.slice(0, 40), mitre: lv === 5 ? 'T1110' : undefined, fields: { user: s(o(e.details).username), src_ip: s(e.ipAddress), client: s(e.clientId) } }); }),
      ...a(admin).map(o).filter(e => Number(e.time) > from).map(e => { const res = s(e.resourceType); const lv = /ROLE|CLIENT_SCOPE|REALM|USER/.test(res) && s(e.operationType) !== 'ACTION' ? 7 : 4;
        return ev({ ts: Number(e.time), host: 'keycloak', source: 'keycloak-admin', msg: `Administration : ${s(e.operationType)} ${res} ${s(e.resourcePath)}`, level: lv, rule: `SX-KC-ADMIN-${lv}`, fields: { src_ip: s(o(e.authDetails).ipAddress), user_id: s(o(e.authDetails).userId) } }); }),
    ];
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const jumpcloud: Driver = {
  id: 'k16', mode: 'pull', what: 'Directory Insights JumpCloud : connexions (annuaire, SSO, LDAP, RADIUS, postes), échecs, changements d\'administration.',
  fields: [{ k: 'apiKey', label: 'Clé d\'API', type: 'secret', required: true }],
  steps: ['JumpCloud › menu du compte (en haut à droite) › My API Key (administrateur en lecture seule recommandé).'],
  docs: 'https://docs.jumpcloud.com/api/insights/directory/1.0/index.html',
  async pull(cfg, cursor) {
    const j = a(await getJson('https://api.jumpcloud.com/insights/directory/v1/events', { method: 'POST', headers: { 'x-api-key': cfg.apiKey, 'content-type': 'application/json' }, body: JSON.stringify({ service: ['all'], start_time: iso(since(cursor) + 1), limit: 1000, sort: 'ASC' }) }));
    const events = j.map(o).map(e => { const ok = e.success !== false; const type = s(e.event_type); const lv = !ok ? 5 : /admin|delete|password_change|mfa/i.test(type) ? 6 : 2;
      const who = s(o(e.initiated_by).email) || s(e.username);
      return ev({ ts: t(e.timestamp), host: s(e.client_ip) || 'jumpcloud', source: 'jumpcloud', msg: `${type} ${ok ? 'réussi' : 'échoué'} — ${who}`, level: lv, rule: `SX-JC-${lv}`, mitre: !ok ? 'T1110' : undefined, fields: { user: who, src_ip: s(e.client_ip), service: s(e.service) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};
