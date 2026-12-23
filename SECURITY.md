# Sécurité de Sygnx

Sygnx est un outil de sécurité : il doit être plus exigeant que ce qu'il surveille. Ce document dit comment
signaler une faille, ce qui protège la plateforme aujourd'hui, et ce qui reste à faire.

## Signaler une vulnérabilité

- **Ne publiez pas d'issue publique.** Utilisez le signalement privé de GitHub :
  [Security › Report a vulnerability](https://github.com/mond1-d3v/SIEM_Sygnx/security/advisories/new).
- Indiquez la version (`/healthz` ou pied du menu), les étapes pour reproduire et l'impact constaté.
- Accusé de réception sous 72 h, premier diagnostic sous 7 jours, correctif ou mesure de contournement visé
  sous 30 jours pour une faille grave. Vous êtes crédité dans le CHANGELOG si vous le souhaitez.
- Recherche de bonne foi bienvenue sur **votre propre installation**. Pas de test sur l'installation d'un tiers,
  pas d'accès aux données d'autrui, pas de déni de service.

| Version | Correctifs de sécurité |
|---|---|
| 1.3.x | Oui |
| 1.2.x | Oui, jusqu'au 30/06/2027 |
| < 1.2 | Non : mettez à jour |

## Protections en place

Chaque point ci-dessous est dans le code ; ceux marqués ✓ sont aussi couverts par `npm test`.

**Comptes et sessions** (`server/auth.ts`, `server/security.ts`)
- Mots de passe hachés avec scrypt (N = 2^15, r = 8, p = 1), politique de longueur et de diversité ✓.
- Double authentification TOTP **obligatoire** pour tous les comptes, code non rejouable ✓.
- Limitation des tentatives par adresse et par compte ✓, message d'erreur identique quel que soit le champ faux.
- Session dans un cookie `HttpOnly; SameSite=Strict` (`__Host-` et `Secure` en HTTPS), jeton anti-CSRF exigé sur
  toute requête qui modifie des données, expiration par inactivité et durée maximale.
- Mot de passe initial aléatoire, affiché une seule fois et effacé après la première connexion.

**Données** (`server/db.ts`, `server/security.ts`)
- Secrets des connecteurs, clés et certificats chiffrés en AES-256-GCM ✓ ; dossier de données en droits 700.
- Journal d'audit chaîné par SHA-256 ; des déclencheurs SQLite refusent toute modification ou suppression, et la
  vérification détecte une entrée altérée ✓.
- Requêtes SQL toujours paramétrées, y compris celles du langage de recherche ✓ ; caractères de contrôle retirés
  des recherches, erreurs de syntaxe plein texte renvoyées en 400 ✓.
- Dossiers de preuves signés en Ed25519 ; clé privée chiffrée au repos, jamais exportée ; toute altération du
  contenu ou de son empreinte est détectée, y compris par le vérificateur autonome ✓.

**Console** (`security-headers.ts`)
- CSP stricte (`default-src 'none'`, aucun script ni style en ligne) avec Trusted Types, `frame-ancestors 'none'`,
  HSTS en HTTPS, `nosniff`, `no-referrer`, COOP/COEP/CORP.
- Aucun `dangerouslySetInnerHTML` ni `eval` ; export CSV protégé contre l'injection de formules.
- La démo ne contacte jamais le serveur : elle ne peut ni lire ni modifier des données réelles.

**Agents** (`agent/`, `server/agents.ts`)
- Enrôlement par jeton à durée et nombre d'utilisations limités ; chaque agent a ensuite son propre secret.
- HTTPS obligatoire pour les agents (sauf en local ou avec `SYGNX_ALLOW_HTTP_AGENTS=1`).
- **Aucune exécution de commande à distance.** Les seules actions possibles sont `refresh`, `updates-check` et
  `logs-flush`, vérifiées sur liste blanche par le serveur et par l'agent.
- Un agent révoqué reçoit `410` et se désinstalle.

**Fonctions actives**
- Diagnostic d'exposition et test web uniquement sur un domaine dont la propriété est prouvée (enregistrement DNS
  TXT ou fichier `.well-known`), après une attestation d'autorisation enregistrée dans le journal.
- Expressions régulières des règles personnalisées vérifiées contre le ReDoS.

**Intégrité des journaux et données personnelles** ✓
- Scellement quotidien : empreinte SHA-256 chaînée de chaque jour, lots signés Ed25519, horodatés RFC 3161 et
  chaînés ; la vérification signale toute ligne modifiée ou supprimée hors purge de rétention.
- Pseudonymisation RGPD par HMAC-SHA256 (clé propre à l'installation, chiffrée au repos) ; levée d'un pseudonyme
  réservée aux administrateurs, avec motif obligatoire, limitée en nombre et tracée.
- Archivage S3 signé en AWS Signature V4 (vérifiée contre les vecteurs officiels), secret chiffré au repos ; la
  rétention ne purge jamais un événement non archivé.
- Vue prestataire : clés des clients chiffrées, consoles clientes en HTTPS, aucune redirection suivie, réponses
  limitées à 64 Ko et revalidées champ par champ.

**Tests d'attaque de bout en bout** (`test/http.e2e.test.ts`, sur le vrai serveur, base jetable) ✓
- Chacune des routes privées refuse une requête sans session (401) ; chaque route d'administration refuse un
  compte « utilisateur » (403), repérées automatiquement dans le code.
- Jeton anti-CSRF manquant ou faux, origine étrangère, cookie de session forgé : refusés.
- Traversée de chemins (`..`, encodages `%2e`, `%5c`), corps non JSON (415), géants (413) ou invalides (400).
- Injections SQL et FTS, octet NUL, identifiants malformés : jamais d'erreur interne.
- Webhooks entrants sans jeton ni signature : refusés avant toute lecture du corps.
- Fuzzing de toutes les routes authentifiées (pollution de prototype, types inattendus, chaînes géantes, URL
  internes) : aucune erreur 500, aucune escalade de rôle.
- Force brute sur la connexion limitée (429).

**Chaîne d'approvisionnement**
- Serveur sans aucune dépendance npm à l'exécution (Node et `node:sqlite` uniquement).
- `.npmrc` : `ignore-scripts=true` et `save-exact=true` ; installation avec `npm ci`.
- Intégration continue : audit des dépendances, tests, typecheck, lint, build, construction Docker et démarrage « healthy ».
- Publications signées avec cosign (sans clé, identité du workflow, journal Rekor), SBOM CycloneDX et provenance SLSA
  de l'image : voir « Vérifier une publication ».

## Vérifier une publication

Chaque version publiée par le workflow `release.yml` est signée avec cosign, sans clé : la signature est liée à
l'identité du workflow GitHub qui a construit la version et inscrite au journal public Sigstore (Rekor).

```sh
# Image
cosign verify ghcr.io/mond1-d3v/sygnx:1.4.1 \
  --certificate-identity-regexp '^https://github.com/mond1-d3v/SIEM_Sygnx/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# Fichier d'une publication (paquet, script, SBOM…), avec son fichier .sigstore.json
cosign verify-blob sygnx-agent_1.4.1_all.deb --bundle sygnx-agent_1.4.1_all.deb.sigstore.json \
  --certificate-identity-regexp '^https://github.com/mond1-d3v/SIEM_Sygnx/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c SHA256SUMS --ignore-missing
```

L'image porte aussi son SBOM et sa provenance SLSA (`docker buildx imagetools inspect … --format '{{json .SBOM}}'`) ;
le SBOM CycloneDX des dépendances de la console est joint à chaque publication.

## Modèle de menace de l'agent

| Menace | Ce qui la limite aujourd'hui | Reste à faire |
|---|---|---|
| Le serveur Sygnx est compromis et veut prendre la main sur les machines | L'agent n'exécute rien qui vienne du serveur ; liste blanche de 3 actions | — |
| Un attaquant usurpe le serveur pendant l'installation | HTTPS, certificat vérifié par `curl` et PowerShell ; commande « vérifiée » qui compare l'empreinte SHA-256 du script avant de l'exécuter | Paquets signés (.deb, .rpm, .msi) |
| Un attaquant vole le secret d'un agent | Il peut seulement envoyer de faux événements pour cette machine ; révocation en un clic | Rotation automatique du secret |
| L'agent envoie des données sensibles | Lignes de commande Windows filtrées sur la machine ; aucun contenu de fichier | Liste de champs envoyés documentée par source |
| Un attaquant forge ou rejoue une connexion SSO | PKCE S256, state à usage unique lié au navigateur par cookie, nonce, signature du jeton vérifiée (RS/PS/ES, jamais `none` ni HS), émetteur exact (multi-locataire refusé), audience et azp, dates ; liaison par (émetteur, sub) ; identifiant sans domaine jamais lié | — |
| Un compte volé utilise la réponse active pour couper des services | Action unique (ban d'IP), durée bornée, TOTP à chaque blocage, plafond horaire, console / agents / adresse de l'auteur / liste protégée / réseau interne jamais bloqués, levée ciblée, journal d'audit et chronologie de l'incident | — |
| Un administrateur malveillant efface ses traces | Journal d'audit chaîné non modifiable par l'application | Export horodaté vers un stockage externe |

## Limites connues

- **Pas encore d'audit de sécurité indépendant.** Il est prévu avant toute mise en production à grande échelle.
- La clé de chiffrement des secrets est stockée dans le dossier de données : protégez ce dossier et ses sauvegardes
  comme le serveur lui-même.
- Les publications ne sont pas encore signées (cosign) et ne fournissent pas de SBOM.
- SSO OpenID Connect : la confiance repose sur l'annuaire configuré ; un compte SSO sans MFA côté annuaire n'est
  protégé que par son mot de passe d'annuaire (activez « Exiger la MFA de l'annuaire » ou l'accès conditionnel).
  SAML n'est pas pris en charge.

## Avant de mettre Sygnx en production

1. Placez la console derrière HTTPS (profil `https` de Docker Compose, nginx, ou certificat importé).
2. Remplacez le contact de `public/.well-known/security.txt` par celui de votre organisation.
3. Limitez l'accès réseau à la console aux postes d'administration.
4. Sauvegardez le volume ou le dossier de données, chiffré.
