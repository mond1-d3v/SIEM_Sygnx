// Client de l'API Sygnx (espace réel). Même origine uniquement (CSP connect-src 'self'), cookie de session HttpOnly
// géré par le navigateur, jeton anti-CSRF envoyé dans un en-tête sur toutes les requêtes qui modifient.

import { isDemo } from '../security/storage';

let csrf = '';
export const setCsrf = (t: string | null | undefined) => { csrf = t ?? ''; };
/** Jeton anti-CSRF courant, pour les envois de fichier faits hors de api() (suivi de progression). */
export const csrfToken = () => csrf;

export class ApiError extends Error {
  status: number; code: string; detail?: string;
  constructor(status: number, code: string, detail?: string) { super(detail ?? code); this.status = status; this.code = code; this.detail = detail; }
}

/** Messages lisibles pour les codes d'erreur renvoyés par le serveur. */
const MESSAGES: Record<string, string> = {
  identifiants_invalides: 'Identifiant ou mot de passe incorrect.',
  code_invalide: 'Code incorrect ou expiré.',
  phrase_trop_courte: 'Phrase de passe trop courte : 12 caractères au moins.',
  phrase_ou_fichier_invalide: 'Phrase de passe incorrecte, ou fichier modifié ou incomplet. Rien n\'a été changé.',
  sauvegarde_invalide: 'Ce fichier n\'est pas une sauvegarde Sygnx valide.',
  base_invalide: 'La base contenue dans la sauvegarde est endommagée : rien n\'a été changé.',
  version_plus_recente: 'Cette sauvegarde vient d\'une version plus récente de Sygnx : mettez Sygnx à jour d\'abord.',
  cle_maitresse_differente: 'SYGNX_MASTER_KEY est définie sur ce serveur et diffère de la clé de la sauvegarde.',
  yaml_invalide: 'Fichier YAML illisible.',
  trop_de_regles: 'Au plus 200 règles par import.',
  import_en_cours: 'Un import est déjà en cours.',
  requete_invalide: 'Requête de recherche invalide.',
  console_cliente_injoignable: 'Console du client injoignable ou clé refusée.',
  deja_presente: 'Déjà présent dans la liste.',
  scellement_echec: 'Le scellement des journaux a échoué (voir le journal du serveur).',
  stockage_injoignable: 'Stockage objet injoignable ou accès refusé.',
  stockage_echec: 'Le stockage objet a refusé l\'archivage.',
  archivage_inactif: 'Archivage froid non configuré.',
  reponse_non_configuree: 'Réponse active non configurée (Paramètres › Règles & alertes).',
  crowdsec_injoignable: 'CrowdSec injoignable ou identifiants de machine refusés.',
  crowdsec_echec: 'CrowdSec a refusé l\'action.',
  adresse_protegee: 'Adresse protégée : blocage refusé.',
  deja_bloquee: 'Cette adresse est déjà bloquée.',
  deja_leve: 'Ce blocage est déjà levé ou expiré.',
  plafond_blocages: 'Plafond de blocages par heure atteint.',
  annuaire_injoignable: 'Annuaire injoignable ou mal configuré.',
  mfa_requise: 'Cette action se confirme par un code TOTP Sygnx : activez-le dans la fenêtre qui s\'ouvre.',
  totp_deja_actif: 'La double authentification est déjà active.',
  tsa_injoignable: 'L\'autorité d\'horodatage n\'a pas répondu un jeton valide.',
  aucun_canal_rapport: 'Aucun canal actif n\'est abonné au rapport hebdomadaire.',
  operation_en_cours: 'Une sauvegarde ou une restauration est déjà en cours.',
  trop_volumineux: 'Fichier trop volumineux.',
  portee_invalide: 'Portée invalide : lecture seule, ou lecture et incidents.',
  duree_invalide: 'Durée de validité invalide : de 1 à 365 jours.',
  trop_de_cles: 'Trop de clés actives (50 au plus) : révoquez celles qui ne servent plus.',
  cle_inconnue: 'Clé inconnue.',
  nom_invalide: 'Nom invalide.',
  nom_utilise: 'Ce nom est déjà utilisé.',
  ticket_expire: 'Délai dépassé : recommencez la connexion.',
  trop_de_tentatives: 'Trop de tentatives : patientez une minute.',
  mot_de_passe_faible: 'Mot de passe trop faible.',
  code_totp_invalide: 'Code à 6 chiffres incorrect : vérifiez l\'heure de votre téléphone.',
  identifiant_pris: 'Cet identifiant existe déjà.',
  url_invalide: 'Adresse invalide : elle doit commencer par https:// ou http://.',
  url_avec_identifiants: 'N\'indiquez pas d\'identifiants dans l\'adresse.',
  trop_de_cibles: 'Nombre maximal d\'API supervisées atteint (100).',
  domaine_invalide: 'Nom de domaine invalide.',
  trop_de_domaines: 'Nombre maximal de domaines atteint (50).',
  attestation_requise: 'Cochez l\'attestation d\'autorisation.',
  preuve_introuvable: 'Preuve introuvable : vérifiez l\'enregistrement (ou le fichier) et réessayez dans quelques minutes.',
  domaine_non_verifie: 'Ce domaine doit d\'abord être vérifié.',
  analyse_en_cours: 'Une analyse de ce domaine est déjà en cours.',
  droits_insuffisants: 'Action réservée aux administrateurs.',
  non_authentifie: 'Session expirée : reconnectez-vous.',
  csrf: 'Requête refusée (jeton de sécurité) : rechargez la page.',
  reseau: 'Serveur Sygnx injoignable.',
  demo: 'Démo : aucune requête n\'est envoyée au serveur. Les vraies analyses sont réservées à l\'espace réel.',
  trivy_absent: 'Trivy n\'est pas installé sur le serveur Sygnx (voir README › Trivy).',
  image_invalide: 'Référence d\'image invalide (ex. nginx:1.27 ou registry.exemple.fr/app:2.1).',
  cve_invalide: 'Identifiant CVE invalide (ex. CVE-2024-3400).',
  cible_non_verifiee: 'Cette adresse n\'appartient à aucun domaine vérifié : prouvez d\'abord sa propriété dans Exposition externe.',
  scan_en_cours: 'Une analyse est déjà en cours.',
  cle_nvd_format: 'Format de clé invalide : la clé NVD ressemble à 1a2b3c4d-1a2b-1a2b-1a2b-1a2b3c4d5e6f.',
  cle_nvd_refusee: 'La NVD a refusé cette clé : vérifiez-la (lien d\'activation reçu par e-mail cliqué ?) et réessayez.',
  nvd_injoignable: 'La NVD est injoignable pour le moment : réessayez dans quelques minutes.',
  cle_nvd_env: 'La clé NVD est définie par le serveur (SYGNX_NVD_KEY) : modifiez-la dans sa configuration.',
  confirmation_requise: 'Confirmation requise.',
  maj_en_cours: 'Une mise à jour de ce service est déjà en cours.',
  adresse_invalide: 'Adresse invalide : indiquez une adresse IP (10.0.0.1) ou un réseau (10.0.0.0/24).',
  ports_identiques: 'Les récepteurs TCP et TLS doivent utiliser deux ports différents.',
  trop_de_sources: 'Nombre maximal de sources atteint (500).',
  certificat_invalide: 'Certificat illisible : collez le contenu PEM (-----BEGIN CERTIFICATE-----…).',
  cle_invalide: 'Clé privée illisible : collez le contenu PEM (-----BEGIN PRIVATE KEY-----…).',
  cle_chiffree: 'Cette clé privée est protégée par une phrase de passe : exportez-la sans phrase de passe (openssl pkey -in cle.pem -out cle-claire.pem).',
  cle_ne_correspond_pas: 'La clé privée ne correspond pas à ce certificat.',
  certificat_expire: 'Ce certificat est expiré.',
  reglage_env: 'Ce réglage est imposé par la configuration du serveur (variables d\'environnement) : modifiez-le à cet endroit.',
  dernier_admin: 'Impossible : il doit rester au moins un administrateur actif.',
  impossible_sur_soi: 'Action impossible sur votre propre compte.',
  invitation_en_cours: 'Une invitation est déjà en cours pour cet identifiant : annulez-la d\'abord.',
  html_interdit: 'HTML refusé : les scripts, formulaires, iframes, attributs on…= et liens javascript: ne sont pas autorisés dans un e-mail.',
  modele_invalide: 'Modèle invalide.',
  auth_sans_tls: 'Authentification SMTP refusée sans chiffrement : choisissez TLS (465) ou STARTTLS (587).',
};
const FIELD: Record<string, string> = { name: 'nom', login: 'identifiant', email: 'e-mail', title: 'fonction', url: 'adresse', match: 'adresses', smtpHost: 'serveur SMTP', smtpPort: 'port SMTP', from: 'expéditeur', to: 'destinataires', port: 'port', type: 'type', role: 'rôle', note: 'commentaire' };
export const errorText = (e: unknown) => {
  if (e instanceof ApiError) {
    if (e.code === 'champ_invalide') return `Champ invalide : ${FIELD[e.detail ?? ''] ?? e.detail ?? '?'}.`;
    if ((e.code === 'mot_de_passe_faible' || e.code === 'modele_invalide') && e.detail) return `${MESSAGES[e.code]} ${e.detail}`;
    return MESSAGES[e.code] ?? e.detail ?? `Erreur ${e.status}`;
  }
  return 'Erreur inattendue.';
};

export async function api<T>(path: string, opts: { method?: 'GET' | 'POST'; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  // Verrou de la démo : aucune requête ne part vers le serveur, même si une session réelle est ouverte dans le navigateur.
  // Les pages de la démo n'affichent que des résultats factices calculés localement.
  if (isDemo()) throw new ApiError(0, 'demo');
  const method = opts.method ?? (opts.body === undefined ? 'GET' : 'POST');
  let r: Response;
  try {
    r = await fetch(path, {
      method, credentials: 'same-origin', cache: 'no-store', signal: opts.signal, redirect: 'error',
      headers: { Accept: 'application/json', ...(method !== 'GET' ? { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf } : {}) },
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e;
    throw new ApiError(0, 'reseau');
  }
  let data: unknown = null;
  if ((r.headers.get('content-type') ?? '').includes('application/json')) { try { data = await r.json(); } catch { data = null; } }
  if (!r.ok) {
    const d = (data ?? {}) as { error?: string; message?: string };
    // Seule une session absente ou expirée déconnecte (un code TOTP faux, aussi en 401, ne doit pas fermer la session).
    if (r.status === 401 && d.error === 'non_authentifie') window.dispatchEvent(new CustomEvent('sygnx:unauth'));
    if (r.status === 403 && d.error === 'mfa_requise') window.dispatchEvent(new CustomEvent('sygnx:mfa-required'));
    throw new ApiError(r.status, d.error ?? (r.status === 404 ? 'introuvable' : 'erreur'), d.message);
  }
  return data as T;
}
