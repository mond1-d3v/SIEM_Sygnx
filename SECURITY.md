# Sécurité de Sygnx

Ce document décrit les protections en place dans la console web (phase 1, maquette) et celles qu'il faudra ajouter côté serveur en phase 2.

> **Phase 1** : aucune authentification réelle, aucune donnée envoyée. Toute la sécurité décrite ici concerne le navigateur et le serveur de fichiers statiques. Les contrôles d'accès réels (authentification, autorisations, limitation des tentatives) devront **toujours** être appliqués côté serveur : un contrôle fait seulement dans le navigateur se contourne.

## 1. En-têtes HTTP

Ils sont définis en un seul endroit, `security-headers.ts`, et appliqués :

| Environnement | Comment |
|---|---|
| `npm run dev` | En-têtes de base (pas de CSP : le rechargement à chaud de React a besoin d'un script en ligne) |
| `npm run preview` | Tous les en-têtes de production, sans HSTS (HTTP local) |
| `dist/_headers` | Généré au build pour Netlify / Cloudflare Pages |
| `deploy/nginx.conf` | Configuration nginx de production (valeurs recopiées, à garder synchronisées) |
| `<meta>` dans `dist/index.html` | Copie de la CSP, en filet de sécurité si le serveur ne l'envoie pas |

| En-tête | Valeur | Protège contre |
|---|---|---|
| `Content-Security-Policy` | `default-src 'none'`, scripts, styles, polices et connexions limités à la même origine, aucun script ni style en ligne | XSS, injection de ressources externes, exfiltration |
| (CSP) `require-trusted-types-for 'script'` | `innerHTML`, `eval` et équivalents sont bloqués par le navigateur | XSS par le DOM |
| (CSP) `frame-ancestors 'none'` + `X-Frame-Options: DENY` | La console ne peut pas être intégrée dans une iframe | Clickjacking |
| `Strict-Transport-Security` | 2 ans, sous-domaines, preload | Rétrogradation vers HTTP |
| `X-Content-Type-Options: nosniff` | | Interprétation d'un fichier sous un autre type |
| `Referrer-Policy: no-referrer` | | Fuite d'URL internes vers d'autres sites |
| `Permissions-Policy` | Caméra, micro, géolocalisation, paiement, USB… désactivés | Abus des API du navigateur |
| `Cross-Origin-Opener/Embedder/Resource-Policy` | `same-origin` / `require-corp` | Attaques entre fenêtres, fuites par canaux auxiliaires (Spectre) |
| `Cache-Control: no-store` sur la page | | Console restée dans le cache d'un poste partagé |

Vérifié dans Chrome sur la build de production : les 15 pages se chargent sans violation CSP ni erreur, et une affectation `innerHTML` est bien refusée.

## 2. Application

- **Session** (`src/security/session.ts`) : identifiant aléatoire cryptographique et neuf à chaque connexion (contre la fixation de session), gardé dans `sessionStorage` (effacé à la fermeture de l'onglet). L'expiration suit les réglages *Sécurité & accès* : inactivité (30 min par défaut, alerte 1 min avant) et durée maximale (12 h). La déconnexion purge les données de l'application et se propage aux autres onglets.
- **Stockage local** (`src/security/storage.ts`) : son contenu est traité comme une entrée non fiable. Les valeurs sont lues sans risque de plantage, puis validées (type, bornes, liste de valeurs). Les clés inconnues des paramètres sont ignorées, ce qui empêche la pollution de prototype. **Aucun secret n'est jamais écrit dans le stockage.**
- **Connexion** : vrai formulaire (`method="post"`, donc jamais de mot de passe dans l'URL), attributs `autocomplete` corrects (`username`, `current-password`, `one-time-code`), message d'erreur générique (on ne dit pas si c'est l'identifiant ou le mot de passe qui est faux), mot de passe effacé de la mémoire dès l'étape suivante.
- **Actions privilégiées** (correctifs root, pentest) : mot de passe et code TOTP jamais conservés, `autocomplete="off"` pour que le navigateur n'enregistre pas les mots de passe root.
- **Journal d'activité** (`src/activity/journal.ts`) : chaque action est enregistrée avec l'horodatage, le compte, la session, la catégorie, la cible et le détail des valeurs modifiées (« ancienne → nouvelle »). Sont tracés : connexions (y compris les échecs), déconnexions, expirations de session, pages consultées, paramètres, scans, correctifs, pentests, inventaire, cartographie, intégrations et exports. Les entrées sont chaînées par SHA-256 : « Vérifier l'intégrité » détecte toute entrée modifiée, supprimée ou réordonnée. L'export CSV neutralise l'injection de formules (`=`, `+`, `-`, `@`). Le journal est aussi versé dans le Threat hunting (source `sygnx-audit`). Limite de la phase 1 : le journal est stocké dans le navigateur, et quelqu'un qui le réécrit entièrement en recalculant les empreintes passe la vérification. En phase 2, il doit être écrit côté serveur, en ajout seul.
- **Inventaire modifiable** (`src/data/inventory.ts`) : noms d'hôte, adresses IPv4, CIDR et noms de site validés à la saisie et à la relecture du stockage ; noms et adresses uniques.
- **Mode démo** (`src/security/storage.ts`) : la démo sans inscription écrit dans `sessionStorage` sous le préfixe `demo:`, jamais dans les données réelles. L'espace (réel ou démo) est figé au chargement de la page, et l'entrée comme la sortie rechargent la page après avoir attendu la fin des écritures du journal : une écriture asynchrone ne peut donc pas passer d'un espace à l'autre. Quitter la démo efface tout son espace.
- **Correctifs** (`src/components/FixFlow.tsx`) : plan détaillé (étapes, changements avant → après, redémarrages, risque), simulation (dry-run), puis exécution avec MFA si privilégiée. Chaque étape est journalisée, et chaque correctif garde une procédure de retour arrière.
- **Diagnostic d'exposition** (`src/data/exposure.ts`) : lancé uniquement sur un domaine dont la propriété est prouvée (DNS TXT ou fichier .well-known), après attestation d'autorisation journalisée (article 323-1 du Code pénal). Phase 1 : vérification et résultats simulés.
- **Rapports exportés** (`src/lib/report.ts`) : HTML autonome, toutes les données échappées, avec une CSP propre au document (aucun script, aucune ressource externe). Les dossiers de preuves embarquent la dernière empreinte du journal (scellé).
- **security.txt** (RFC 9116) : `public/.well-known/security.txt`, autorisé explicitement dans `deploy/nginx.conf`. **Contact et URL à remplacer avant la mise en production.**
- **Anti-clickjacking côté script** : si la page est chargée dans un cadre, elle refuse de s'afficher.
- **Aucun HTML brut** : pas de `dangerouslySetInnerHTML`, pas d'`eval` ; React échappe tout le texte affiché.
- **Build** : pas de source maps en production, aucune ressource en `data:` sauf les logos SVG, pages chargées à la demande.
- **Indexation** : `robots.txt` et `<meta name="robots" content="noindex">`, pour que la console ne soit pas indexée.

## 3. Chaîne d'approvisionnement

- `.npmrc` : `ignore-scripts=true`, donc aucun script d'installation de dépendance n'est exécuté. Seul `fsevents`, optionnel et propre à macOS, en a un. Il contient aussi `save-exact=true`.
- `package-lock.json` versionné : installer avec `npm ci`.
- `npm audit` : 0 vulnérabilité au 15/12/2026. À lancer en intégration continue.
- Toutes les polices et tous les logos sont embarqués : aucun CDN tiers.

## 4. À faire en phase 2 (backend)

| Sujet | Exigence |
|---|---|
| Authentification | Session dans un cookie `HttpOnly; Secure; SameSite=Strict; __Host-` posé par le serveur. Jamais de jeton dans `localStorage`. |
| MFA | TOTP / WebAuthn vérifiés côté serveur. Nouvelle demande MFA pour chaque action root ou pentest. |
| Mots de passe | Hachage Argon2id, vérification HIBP par k-anonymat, longueur minimale 14 (réglage existant). |
| Force brute | Limitation de débit et verrouillage progressif côté serveur (réglage « Verrouillage après échecs »). |
| CSRF | Cookie `SameSite=Strict` + jeton anti-CSRF ou vérification de l'en-tête `Origin` sur toutes les requêtes qui modifient des données. |
| Autorisations | Contrôle du rôle sur **chaque** requête API (le menu caché ne protège rien). |
| Temps réel | WebSocket/SSE en `wss://` authentifié ; ajouter l'origine dans `connect-src`. |
| Audit | Journal des actions inaltérable (ajout seul), horodaté, exportable vers le SIEM. |
| Rapports CSP | Ajouter `report-to` pour recevoir les violations en production. |

## Signaler une vulnérabilité

À définir avant la mise en production : adresse de contact dédiée et fichier `/.well-known/security.txt` (RFC 9116).

© 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Voir LICENSE.
