// Pilotes en webhooks entrants uniquement (aucune API à interroger).
import { o, a, s, t, ev, type NormEvent, type Driver } from './common.ts';

const generic = (id: string, _source: string, what: string, steps: string[], map: (h: Record<string, string | string[] | undefined>, e: Record<string, unknown>) => NormEvent[], docs?: string): Driver =>
  ({ id, mode: 'push', what, fields: [], steps, docs, push: (h, b) => map(h, o(b)) });

export const PUSH: Driver[] = [
  generic('k7', 'kubernetes', 'Journal d\'audit de l\'API Kubernetes : exec dans les pods, accès aux secrets, création de rôles, suppressions, accès refusés.', [
    'Créez une politique d\'audit (audit-policy.yaml), par exemple niveau Metadata pour secrets, pods/exec et rbac.',
    'Créez un kubeconfig pointant vers l\'URL du webhook Sygnx, avec le jeton affiché après l\'enregistrement (user.token).',
    'kube-apiserver : --audit-policy-file=… --audit-webhook-config-file=… (fichier kubeconfig ci-dessus).',
    'Kubernetes managé : utilisez l\'export d\'audit de votre fournisseur (GKE, AKS, EKS) vers un webhook si disponible.'], (_h, e) =>
    a(e.items).map(o).filter(x => /create|update|patch|delete/.test(s(x.verb)) || o(x.objectRef).resource === 'secrets' || Number(o(x.responseStatus).code) >= 401).slice(0, 2000).map(x => {
      const ref = o(x.objectRef); const res = s(ref.resource); const sub = s(ref.subresource); const verb = s(x.verb); const code = Number(o(x.responseStatus).code) || 0; const user = s(o(x.user).username);
      const lv = sub === 'exec' || sub === 'attach' ? 9 : /clusterrolebindings|rolebindings/.test(res) && verb === 'create' ? 10 : res === 'secrets' && !/^system:/.test(user) ? 6 : code === 401 || code === 403 ? 5 : verb === 'delete' ? 4 : 2;
      return ev({ ts: t(x.requestReceivedTimestamp), host: s(ref.namespace) || 'cluster', source: 'kubernetes-audit', msg: `${verb} ${res}${sub ? '/' + sub : ''} ${s(ref.name)} par ${user}${code >= 400 ? ` (refusé ${code})` : ''}`, level: lv, rule: `SX-K8S-${lv}`, mitre: lv === 9 ? 'T1609' : lv === 10 ? 'T1098' : undefined, fields: { user, src_ip: s(a(x.sourceIPs)[0]), namespace: s(ref.namespace) } });
    }), 'https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/#webhook-backend'),
  generic('k55', 'bitbucket', 'Événements Bitbucket : push, modifications des dépôts, droits, pull requests.', ['Dépôt (ou espace de travail) › Repository settings › Webhooks › Add webhook.', 'URL : celle affichée par Sygnx ; Secret : le jeton affiché ; déclencheurs au choix.'], (h, e) => {
    const k = s(h['x-event-key']); const repo = s(o(e.repository).full_name); const who = s(o(e.actor).display_name);
    return [ev({ ts: Date.now(), host: repo || 'bitbucket', source: 'bitbucket', msg: `Bitbucket ${k}${repo ? ` · ${repo}` : ''}${who ? ` · ${who}` : ''}`, level: /permission|repo:deleted|transfer/.test(k) ? 7 : 3, rule: 'SX-BB', fields: { user: who, repo } })];
  }, 'https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/'),
  generic('k56', 'jenkins', 'Résultats des builds Jenkins (échecs, instabilités) envoyés par le plugin Notification.', ['Installez le plugin « Notification » dans Jenkins.', 'Job › Configure › Job Notifications › Add Endpoint : Format JSON, Protocole HTTP, URL Sygnx (jeton inclus dans l\'URL).'], (_h, e) => {
    const b = o(e.build); const st = s(b.status); const done = s(b.phase) === 'COMPLETED' || s(b.phase) === 'FINALIZED';
    return done || st ? [ev({ ts: Date.now(), host: s(e.name) || 'jenkins', source: 'jenkins', msg: `Build ${s(e.name)} #${s(b.number)} : ${st || s(b.phase)}`, level: st === 'FAILURE' ? 4 : 2, rule: 'SX-JNK', fields: { url: s(b.full_url, 400) } })] : [];
  }, 'https://plugins.jenkins.io/notification/'),
  generic('k57', 'terraform', 'Notifications Terraform Cloud / HCP Terraform : exécutions en erreur, en attente de validation, appliquées.', ['Workspace › Settings › Notifications › Create a notification › Webhook.', 'URL : celle affichée par Sygnx ; Token : le jeton affiché (signature HMAC).'], (_h, e) =>
    a(e.notifications).map(o).map(n => ev({ ts: t(n.run_updated_at), host: s(e.workspace_name) || 'terraform', source: 'terraform', msg: `${s(n.message)} (${s(n.trigger)}) — ${s(e.run_message)}`, level: /errored/.test(s(n.trigger)) ? 5 : /needs_attention/.test(s(n.trigger)) ? 4 : /applying|completed/.test(s(n.trigger)) ? 3 : 2, rule: 'SX-TFC', fields: { user: s(n.run_updated_by), url: s(e.run_url, 400) } })), 'https://developer.hashicorp.com/terraform/cloud-docs/workspaces/settings/notifications'),
  generic('k58', 'awx', 'Notifications Ansible AWX / Automation Controller : jobs en échec ou réussis, inventaires concernés.', ['AWX › Administration › Notifications › Add : type Webhook, URL Sygnx, en-tête Authorization: Bearer <jeton>.', 'Associez la notification aux modèles de job (onglet Notifications).'], (_h, e) =>
    [ev({ ts: Date.now(), host: s(e.inventory) || 'awx', source: 'awx', msg: `Job ${s(e.name)} #${s(e.id)} : ${s(e.status)} (lancé par ${s(e.created_by)})`, level: s(e.status) === 'failed' || s(e.status) === 'error' ? 5 : 2, rule: 'SX-AWX', fields: { user: s(e.created_by), url: s(e.url, 400), playbook: s(e.playbook) } })], 'https://docs.ansible.com/automation-controller/latest/html/userguide/notifications.html'),
  generic('k59', 'dockerhub', 'Webhooks Docker Hub : publication de nouvelles images (qui, quel dépôt, quelle étiquette).', ['Docker Hub › dépôt › Webhooks › nom « Sygnx », URL Sygnx (jeton inclus dans l\'URL).'], (_h, e) =>
    [ev({ ts: Date.now(), host: s(o(e.repository).repo_name) || 'dockerhub', source: 'dockerhub', msg: `Image publiée : ${s(o(e.repository).repo_name)}:${s(o(e.push_data).tag)} par ${s(o(e.push_data).pusher)}`, level: 3, rule: 'SX-DH', fields: { user: s(o(e.push_data).pusher) } })], 'https://docs.docker.com/docker-hub/repos/manage/webhooks/'),
  generic('k44', 'backblaze', 'Notifications d\'événements Backblaze B2 : suppressions et écrasements d\'objets (indice de rançongiciel), versions masquées.', ['B2 › Buckets › Event Notifications › Create Rule : types b2:ObjectDeleted:* et b2:HideMarkerCreated:*.', 'URL : celle affichée par Sygnx ; Signing secret : le jeton affiché (signature HMAC-SHA256).'], (_h, e) => {
    const list = a(e.events).map(o);
    const del = list.filter(x => /Deleted|HideMarker/.test(s(x.eventType)));
    if (del.length >= 50) return [ev({ ts: Date.now(), host: s(del[0].bucketName) || 'b2', source: 'backblaze', msg: `${del.length} objets supprimés ou masqués d'un coup dans ${s(del[0].bucketName)} (possible rançongiciel)`, level: 12, rule: 'SX-B2-MASS', mitre: 'T1485' })];
    return list.slice(0, 500).map(x => ev({ ts: t(x.eventTimestamp), host: s(x.bucketName) || 'b2', source: 'backblaze', msg: `${s(x.eventType)} : ${s(x.objectName, 300)}`, level: /Deleted|HideMarker/.test(s(x.eventType)) ? 5 : 2, rule: 'SX-B2' }));
  }, 'https://www.backblaze.com/docs/cloud-storage-event-notifications'),
];
