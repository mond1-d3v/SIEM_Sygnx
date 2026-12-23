<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/logos/sygnx-wordmark-light.png"><img src="public/logos/sygnx-wordmark-dark.png" alt="Sygnx" height="72"></picture></p>

<h3 align="center">L'outil NIS2 des PME qui n'ont pas d'équipe sécurité.</h3>

<p align="center">
<a href="https://github.com/mond1-d3v/SIEM_Sygnx/actions/workflows/tests.yml"><img src="https://github.com/mond1-d3v/SIEM_Sygnx/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/licence-FSL--1.1--ALv2-blue" alt="Licence FSL-1.1-ALv2"></a>
<img src="https://img.shields.io/badge/version-1.4.1-informational" alt="Version 1.4.1">
<img src="https://img.shields.io/badge/node-%E2%89%A5%2022-339933" alt="Node 22 ou plus">
</p>

Sygnx s'installe sur **un** serveur de votre réseau, reçoit les journaux de vos machines et de vos équipements,
détecte ce qui compte pour une PME (force brute, accès RDP depuis Internet, suppression des sauvegardes,
antivirus désactivé…) et **explique chaque alerte en clair** : ce qui s'est passé, ce que ça change pour vous,
quoi faire, la commande exacte et comment vérifier que c'est réglé. Vos journaux restent chez vous.

> **Statut : 1.4.1, programme pilote.** Le cœur (collecte, détection, recherche, incidents, score, conformité)
> fonctionne et est testé ; les réglages qui ne font encore rien sont marqués « Prévu » dans la démo et absents
> de l'espace réel. Sygnx n'a pas encore été audité par un tiers : voir [SECURITY.md](SECURITY.md).

![Vue d'ensemble](docs/screenshots/02-overview.png)

## Ce que les autres SIEM ne font pas : le mode crise NIS2

Un incident grave tombe un vendredi soir. NIS2 vous donne **24 h** pour l'alerte précoce, **72 h** pour la
notification, **un mois** pour le rapport final, et un auditeur vous demandera plus tard de prouver ce qui
s'est passé. Sygnx s'en charge :

1. **Qualifier en 30 secondes.** Dans la fiche de l'incident, deux questions (article 23 §3). Si l'incident est
   important, Sygnx fige l'heure de prise de connaissance et lance le chrono légal.
2. **Rapports pré-remplis.** Alerte précoce, notification, rapport final : en PDF à votre en-tête, avec les
   indicateurs de compromission, les machines touchées et la chronologie tirés de Sygnx. Ce qui manque est
   signalé « À compléter ».
3. **Personne n'oublie l'échéance.** Compte à rebours dans la console, relances sur Slack, Teams ou e-mail 6 h
   et 1 h avant, puis en cas de retard. Chaque envoi est consigné avec la référence de l'autorité.
4. **Des preuves qu'on ne peut pas trafiquer.** Un clic exporte un **dossier signé en Ed25519** : incident,
   alertes, chronologie, déclaration et journal d'audit. Votre auditeur ou votre assureur le vérifie **sans
   Sygnx**, dans son navigateur ou avec un script de 40 lignes :

```console
$ node scripts/verify-evidence.mjs preuves-incident-12.sygnx.json B73F-1FA0-8EC8-701A-C442-E9D6-F079-C968
✓ AUTHENTIQUE : contenu intact et signature Ed25519 valide
```

![Mode crise NIS2](docs/screenshots/25-nis2-incident.png)

## Pour qui

- **Une PME de 50 à 500 personnes** avec un DSI ou un prestataire, mais sans SOC ni analyste sécurité, et des
  obligations NIS2 qui arrivent.
- **Un prestataire informatique (MSP)** qui veut proposer une supervision sécurité à ses clients : le
  multi-organisation est sur la feuille de route.

## Ce que Sygnx fait aujourd'hui

| | |
|---|---|
| **Collecte** | Agents Linux et Windows (lecture seule), syslog UDP/TCP/TLS (FortiGate, pfSense, Cisco, UniFi…), Filebeat et Winlogbeat, 22 API (Microsoft 365, Okta, AWS, GitHub…), webhooks entrants authentifiés. |
| **Détection** | Règles intégrées pour les cas PME, plusieurs règles par événement (la plus grave l'emporte), **corrélation** : seuils (≥ 10 échecs en 5 min), comptage distinct (password spraying), séquences (échecs puis réussite), déduplication. Règles de l'organisation en expressions régulières vérifiées contre le ReDoS. |
| **Recherche** | Côté serveur sur tout l'historique : `host:dc01 level>=10 source.ip:203.0.113.5 "mot de passe" -user:svc_*`, index plein texte SQLite FTS5, alias ECS, pagination, histogramme, export CSV. |
| **Cartographie** | Plan du parc construit à partir des agents (une zone par site), modifiable à la souris ; machines avec incident ouvert cerclées de rouge, machines hors ligne grisées, liste de ce qui est à regarder en premier. |
| **Incidents** | Alertes regroupées par machine et technique MITRE ATT&CK : statut, responsable, commentaires, chronologie, export Markdown ; chaque changement entre dans le journal d'audit chaîné. |
| **Crise NIS2** | Qualification article 23, chrono 24 h · 72 h · 1 mois, rapports pré-remplis (PDF/Markdown), suivi des envois, relances avant échéance, dossiers de preuves signés Ed25519 vérifiables hors ligne. |
| **En clair** | Pour chaque règle : ce qui s'est passé, pour vous, quoi faire, commande, comment vérifier. |
| **Posture** | Score /100 vérifié par l'agent, mises à jour de sécurité en attente (KB, CVE, paquets) enrichies CISA KEV, EPSS et CVSS NVD, audit Active Directory, exposition externe d'un domaine **dont la propriété est prouvée**. |
| **Conformité** | NIS2, hygiène ANSSI, ISO 27001, DORA (référentiels activables), rapport de direction, documents à l'en-tête de l'organisation. |
| **Plateforme** | MFA TOTP obligatoire, journal d'audit chaîné SHA-256 protégé par déclencheurs, secrets chiffrés AES-256-GCM, CSP stricte avec Trusted Types, aucune télémétrie. Chaque version est attaquée par une suite de tests de bout en bout (routes sans session, CSRF, injections, escalade de privilèges, fuzzing) : voir [SECURITY.md](SECURITY.md). |

La **démo** (« Essayer la démo » sur l'écran de connexion) montre l'ensemble avec des données fictives et ne
contacte jamais le serveur. L'**espace réel** part vide et ne montre que ce que vos sources remontent.

## Installer

### Docker (recommandé)

```bash
git clone https://github.com/mond1-d3v/SIEM_Sygnx.git && cd SIEM_Sygnx
docker compose up -d
docker compose logs sygnx      # adresse, identifiant et mot de passe initial aléatoire
```

- Un seul conteneur sans privilèges (console, API, téléchargement des agents, syslog), système de fichiers en
  lecture seule, `no-new-privileges`, aucune capacité Linux ; données dans le volume `sygnx-data`.
- Console publiée sur `127.0.0.1:8787`. Accès réseau : renseignez `SYGNX_DOMAIN`, `SYGNX_PUBLIC_URL=https://…`,
  `SYGNX_TRUST_PROXY=1` dans `.env`, puis `docker compose --profile https up -d` (Caddy et Let's Encrypt).
- **Sur une VM de test** : `SYGNX_BIND=0.0.0.0` dans `.env`, puis `http://<IP>:8787`. En HTTP, les identifiants
  circulent en clair : réservez-le à un réseau de test.
- À la première connexion, Sygnx impose un nouveau mot de passe et la double authentification ; le mot de passe
  initial est alors effacé.
- Mise à jour : `git pull && docker compose up -d --build` (les données sont conservées).

### Sans Docker

Node 22 ou plus, aucune dépendance d'exécution.

```bash
npm ci && npm run build
npm run server       # http://127.0.0.1:8787 ; le code d'activation s'affiche dans le terminal
```

En production : `deploy/sygnx.service` derrière `deploy/nginx.conf`, ou un certificat importé dans la console
(Paramètres › Domaine & HTTPS).

### Premières minutes

1. **Activez votre compte** avec le code affiché au démarrage (mot de passe + application d'authentification).
2. **Déployez un agent** : Agents & actifs › Déployer un agent. La console génère une commande déjà configurée,
   avec un jeton à durée et nombre d'utilisations limités :
   - Linux (systemd) : `curl -fsSL https://…/agent/install.sh | sudo SYGNX_URL=… SYGNX_TOKEN=… bash -s -- install`
   - Windows (PowerShell administrateur) : `$env:SYGNX_URL='…'; $env:SYGNX_TOKEN='…'; irm https://…/agent/install.ps1 | iex`
   - Linux par paquet (publications GitHub, signés avec cosign) :
     `sudo SYGNX_URL=… SYGNX_TOKEN=… apt install ./sygnx-agent_X.Y.Z_all.deb` (ou `dnf install ./sygnx-agent-X.Y.Z-1.noarch.rpm`).
     Pour un déploiement de masse, déposez `SYGNX_URL=…` et `SYGNX_TOKEN=…` dans `/etc/sygnx/enroll.env` avant
     l'installation : le fichier est lu sans être exécuté, puis effacé après l'enrôlement.

   Les agents exigent une console en **HTTPS** : une console en HTTP les refuse (403 `https_obligatoire`), sauf
   depuis la machine du serveur hors Docker. Pour un test isolé uniquement, `SYGNX_ALLOW_HTTP_AGENTS=1` dans
   `.env` puis `docker compose up -d`.

   Le script est servi par votre propre serveur Sygnx (dossier `agent/` de ce dépôt). La fenêtre affiche son
   empreinte SHA-256 et une variante de commande qui la vérifie avant d'exécuter quoi que ce soit. Des paquets
   signés sont prévus.
3. **Branchez vos équipements** : Plateforme › Sources de journaux (syslog, Winlogbeat) et Connecteurs (API).
4. **Ouvrez Incidents et Score & correctifs** : chaque point a son explication et sa commande.

### Sauvegarde et restauration

Paramètres › Sauvegarde & restauration : un fichier `.sygnx-backup` contient toute la plateforme (comptes,
réglages, agents, événements, incidents, journal d'audit, certificats, secrets et clé maîtresse), chiffré par
une phrase de passe (scrypt + AES-256-GCM) que Sygnx ne garde pas. Restaurer vérifie le fichier (intégrité,
base saine, version), redémarre Sygnx et conserve l'état précédent dans `server-data/avant-restauration-…`.

Sur une installation neuve, sans compte :

```bash
docker compose run --rm -v "$PWD/f.sygnx-backup:/tmp/f:ro" sygnx node server/restore-cli.ts /tmp/f
docker compose restart sygnx   # (ou « up -d » s'il était arrêté) : la restauration s'applique au démarrage
```

### API

Paramètres › Clés API : clés à durée limitée, lecture seule ou lecture + incidents, jamais d'administration.
En-tête `Authorization: Bearer sgx_…` ; description OpenAPI 3.1 sur `/api/openapi.json`.
Export des événements au format ECS (Elastic Common Schema, NDJSON) : `/api/events/export?q=…`,
ou bouton « ECS » de la Recherche, pour Elasticsearch, OpenSearch, Splunk ou Sentinel.

### Règles Sigma

Paramètres › Règles & alertes › Règles Sigma : « Paquet SigmaHQ » télécharge la dernière publication officielle
(règles stables et testées, environ 1 100 applicables), « Importer des .yml » ajoute vos propres règles après un
essai sur les derniers événements. Les règles dont la source de journaux n'est pas collectée sont refusées avec
la raison. Couverture complète côté Windows avec Winlogbeat + Sysmon ; l'agent Sygnx couvre le journal Sécurité.

### Authentification unique (SSO)

Paramètres › Utilisateurs & rôles › Authentification unique : OpenID Connect avec Microsoft Entra ID, Google
Workspace, Okta ou Keycloak. Déclarez l'URI de redirection affichée dans l'annuaire, puis collez l'émetteur
(Entra : `https://login.microsoftonline.com/<id-du-locataire>/v2.0`, jamais `common`), l'ID et le secret.
Sygnx contacte l'annuaire avant d'enregistrer. Les comptes peuvent être créés à la première connexion (domaines ou
groupes autorisés obligatoires) et le rôle administrateur suivre un groupe de l'annuaire. Les comptes locaux
restent l'accès de secours. Les actions sensibles se confirment toujours par un code TOTP Sygnx, que chaque
compte SSO active une fois.

### Prestataires (multi-organisation)

Chaque client garde sa propre console Sygnx : données, comptes et clés séparés. Aucun défaut de cloisonnement
logiciel ne peut donc exposer un client à un autre. La page « Organisations clientes » agrège leurs résumés (score,
incidents ouverts, couverture, agents, prochaine échéance NIS2), lus toutes les 5 minutes avec une clé API en
lecture seule créée chez le client (`GET /api/summary`). Aucun événement ni nom de compte ne quitte la console du
client. Les consoles clientes doivent être en HTTPS ; la clé est chiffrée au repos ; l'ajout et le retrait demandent le
code de double authentification et sont tracés.

### Couverture

La vue d'ensemble affiche ce que Sygnx voit réellement : sept domaines pondérés (postes et serveurs,
vulnérabilités, authentifications, activité des processus, réseau, identités cloud, exposition Internet), mesurés sur
les données reçues ces 7 derniers jours et non sur ce qui est configuré. Chaque angle mort est accompagné de l'action
qui le comble. Le temps écoulé entre la création du compte et les premiers constats est affiché (« première valeur en
N min »).

### Scellement des journaux et RGPD

Chaque jour terminé reçoit une empreinte SHA-256 chaînée de toutes ses lignes (alertes et autres événements). Ces
empreintes sont signées en Ed25519 par lot, horodatées RFC 3161, et chaque lot est lié au précédent. Paramètres ›
Rétention & indices › « Vérifier l'intégrité » recalcule tout : une ligne modifiée ou supprimée en dehors de la
purge de rétention est signalée, au jour près.

Pseudonymisation (désactivée par défaut) : après le délai choisi, les noms de compte et les adresses e-mail, plus
les adresses IP en option, sont remplacés par un pseudonyme stable (`p:` suivi de 12 caractères, un HMAC avec une
clé propre à l'installation). La corrélation reste possible. L'identité ne l'est plus, sauf par « Retrouver une
personne », qui demande un motif et qui est tracée au journal d'audit. La pseudonymisation n'agit jamais pendant un
gel légal, ni sur les événements d'un incident encore ouvert, ni sur un jour dont le scellé ne se vérifie plus. Elle
produit une nouvelle version du scellé avec son motif, si bien que la valeur probante reste vérifiable.

### Archivage froid

Paramètres › Rétention & indices › Archivage froid : un stockage objet compatible S3 (OVHcloud, Scaleway, AWS,
MinIO…). Chaque jour terminé part au format ECS (NDJSON compressé, parties de 100 000 événements) avec un
manifeste d'empreintes SHA-256 ; les événements arrivés en retard partent dans une partie de plus. Tant que
l'archivage est actif, la rétention ne supprime que ce qui est déjà archivé. Activez le verrouillage d'objets
(WORM) chez le fournisseur pour des archives inaltérables.

### Réponse active (CrowdSec)

Paramètres › Règles & alertes › Réponse active : déclarez une machine pour Sygnx sur votre CrowdSec
(`cscli machines add sygnx --password …`), puis saisissez l'adresse de l'API locale. Depuis un incident, le
bouton « Bloquer » à côté d'une adresse pose une décision « ban » (1 h, 4 h, 24 h ou 7 jours) appliquée par vos
bouncers. Sygnx ne bloque jamais la console, votre propre adresse, les machines supervisées, la liste protégée
ni, par défaut, le réseau interne. Chaque action exige un code TOTP, au plus 20 par heure, et la levée ne
supprime que la décision posée par Sygnx.

## Ce que l'agent peut et ne peut pas faire

L'agent **lit** : inventaire, métriques, ports en écoute, contrôles de configuration, mises à jour en attente,
journaux de sécurité, audit Active Directory sur un contrôleur de domaine. Sous Windows, seules les lignes de
commande typiques d'un rançongiciel ou d'un PowerShell encodé quittent la machine.

L'agent **n'exécute aucune commande envoyée par le serveur**. Les seules actions à distance sont `refresh`,
`updates-check` et `logs-flush`, vérifiées sur liste blanche des deux côtés. Un agent révoqué s'arrête et se
désinstalle. Détails et modèle de menace : page **Programme pilote** de la console et [SECURITY.md](SECURITY.md).

## Rôles et droits

Chaque compte a l'un des 6 rôles ci-dessous. Le serveur vérifie le rôle à chaque appel d'API, et pas seulement
dans l'interface.

| Rôle | Peut |
|---|---|
| Administrateur | tout : comptes, réglages, connecteurs, clés API, sauvegardes, HTTPS |
| Analyste sécurité | incidents, règles et Sigma, réponse active, exposition externe, scans ; journal de tous |
| Administrateur systèmes | agents et machines, sources de journaux, catalogue, API surveillées ; incidents |
| Opérateur | tout consulter, traiter les incidents (rôle des comptes « utilisateur » existants) |
| Auditeur | lecture seule, avec le journal de tous et la revue des accès |
| Direction (lecture seule) | tableaux de bord, conformité, rapports |

Le rôle se choisit à l'invitation. Il se change ensuite dans **Traçabilité › Comptes** : un changement de rôle ferme
les sessions du compte. Chaque compte choisit sa photo de profil parmi 20 portraits, dans **Paramètres › Mon profil**.

## Exposition externe : vérifier un domaine

Avant toute analyse, il faut prouver la propriété du domaine. La preuve la plus simple est un enregistrement DNS TXT
`_sygnx-challenge`, qui ne demande aucun certificat. Le pas à pas est dans
[docs/verification-domaine.md](docs/verification-domaine.md). Il est aussi rappelé dans la fenêtre de vérification
de la console.

## Connexions sortantes

Le serveur ne contacte que :

| Service | Pourquoi | Ce qui est envoyé |
|---|---|---|
| `www.cisa.gov` | Catalogue des vulnérabilités exploitées (KEV) | Rien (téléchargement) |
| `api.first.org`, `epss.empiricalsecurity.com` | Score EPSS | Identifiants CVE publics |
| `services.nvd.nist.gov`, `raw.githubusercontent.com` | Score CVSS | Identifiants CVE publics |
| `api.github.com` | Nouvelles versions de Sygnx (`SYGNX_UPDATE_CHECK=0` pour couper) | Rien |
| `download.db-ip.com`, `www.spamhaus.org`, `feodotracker.abuse.ch`, `rules.emergingthreats.net` | Pays (DB-IP Lite, CC BY 4.0) et listes d'adresses malveillantes, chaque mois et chaque jour (`SYGNX_GEOIP=0` pour couper) | Rien (téléchargement ; les adresses sont consultées localement) |
| `github.com`, `ghcr.io` | Trivy et sa base, règles SigmaHQ, seulement à votre demande | Rien |
| `timestamp.digicert.com` (ou l'autorité choisie) | Horodatage RFC 3161 des dossiers de preuves (`SYGNX_TSA=0` pour couper) | L'empreinte SHA-256 de la signature, rien d'autre |
| Votre annuaire (Entra ID, Google, Okta…) | Authentification unique, si vous l'activez | Le code d'autorisation à échanger (le navigateur fait le reste) |
| Votre CrowdSec (API locale) | Réponse active, si vous l'activez | L'adresse IP à bloquer, la durée et le motif |
| Consoles de vos clients | Vue prestataire, si vous ajoutez des clients | La clé API du client (lecture seule), pour lire son résumé |
| Votre stockage S3 | Archivage froid, si vous l'activez | Les événements archivés (compressés) |
| `crt.sh`, DNS | Diagnostic d'exposition d'un domaine vérifié | Le nom de domaine |
| Vos services | Connecteurs et notifications que vous configurez | Ce que vous choisissez d'envoyer |

## Développement

```bash
npm ci
npm run dev          # console sur http://localhost:5173 (relaie /api vers npm run server)
npm run server       # serveur sur http://127.0.0.1:8787
npm test             # tests du serveur (node:test, aucune dépendance)
npm run lint         # oxlint
npm run build        # typecheck + build de production
```

```
server/              API, authentification, agents, ingestion, détection, recherche, incidents
  rules.ts           règles sur un événement        correlation.ts  seuils, comptages, séquences
  events.ts          insertion, statistiques, FTS   query.ts        langage de recherche → SQL paramétré
  incidents.ts       regroupement et cycle de vie   drivers/        pilotes des connecteurs
agent/linux, agent/windows   agents de collecte (lecture seule)
src/                 console React (pages/, components/, data/explain.ts pour les explications)
test/                tests node:test et événements anonymisés (test/fixtures/)
deploy/              nginx.conf, sygnx.service
```

| Variable | Défaut | Rôle |
|---|---|---|
| `SYGNX_HOST` / `SYGNX_PORT` | `127.0.0.1` / `8787` | Adresse d'écoute |
| `SYGNX_PUBLIC_URL` | — | URL publique HTTPS utilisée dans les commandes d'installation des agents |
| `SYGNX_DATA` | `server-data` | Base SQLite et clés (droits 700) |
| `SYGNX_TLS_CERT` / `SYGNX_TLS_KEY` | — | HTTPS natif |
| `SYGNX_TRUST_PROXY` | `0` | `1` derrière un proxy (`X-Forwarded-For/Proto`) |
| `SYGNX_AGENT_INTERVAL` | `30` | Intervalle de rapport des agents (s) |
| `SYGNX_METRICS_DAYS` / `SYGNX_EVENTS_DAYS` | `7` / `90` | Rétention par défaut (réglable dans la console) |
| `SYGNX_IDLE_MIN` / `SYGNX_MAX_SESSION_H` | `30` / `12` | Expiration des sessions |
| `SYGNX_ALLOW_HTTP_AGENTS` | `0` | `1` = agents en HTTP (test local uniquement) |
| `SYGNX_NVD_KEY` | — | Clé API NVD (aussi réglable dans la console) |
| `SYGNX_TRIVY` | auto | Chemin de l'exécutable Trivy |
| `SYGNX_UPDATE_CHECK` | `1` | `0` = ne jamais vérifier les nouvelles versions |
| `SYGNX_UPDATE_URL` | — | Manifeste JSON de version (remplace GitHub) |
| `SYGNX_TSA` | DigiCert | Autorité d'horodatage par défaut (adresse), `0` = pas d'horodatage ; réglable dans Crise NIS2 |
| `SYGNX_GEOIP` | `1` | `0` = ne pas télécharger les bases de pays et de réputation (fichiers déposés à la main dans `geo/` toujours lus) |

## Versions

`vX.Y.Z` : **Z** = mise à jour mineure, **Y** = mise à jour majeure, **X** = refonte complète. La version vient de
`package.json`. Historique : [CHANGELOG.md](CHANGELOG.md).

## Feuille de route

- [x] Détection multi-règles, corrélation, recherche serveur, incidents, explications en clair
- [x] Tests automatisés et intégration continue
- [x] Mode crise NIS2 (article 23) et dossiers de preuves signés Ed25519, vérifiables hors ligne
- [x] Suite d'attaques de bout en bout et fuzzing de toutes les routes à chaque envoi
- [x] Assistant « première valeur en moins de 10 minutes » (chronométré) et indicateur de couverture mesuré sur les données reçues
- [x] Sauvegarde et restauration en un clic
- [x] Paquets .deb et .rpm de l'agent, image GHCR multi-architecture, SBOM et signature cosign des publications
- [ ] Installateur .msi de l'agent Windows
- [x] Pays et réputation des adresses IP (bases téléchargées, consultation locale)
- [x] Règles Sigma (SigmaHQ et import), export ECS
- [x] Rapport hebdomadaire par e-mail et messagerie
- [x] Horodatage RFC 3161 des dossiers de preuves (autorité au choix, qualifiée eIDAS possible)
- [x] SSO OpenID Connect (Entra ID, Google Workspace, Okta, Keycloak) avec PKCE
- [x] Réponse active encadrée : blocage d'IP par CrowdSec sur décision humaine, garde-fous et levée
- [x] Archivage froid S3 compatible (signature V4, manifeste d'empreintes, rétention protégée)
- [x] Scellement quotidien des journaux (signé, horodaté, chaîné) et pseudonymisation RGPD
- [x] Multi-organisation pour les prestataires (une console par client, vue prestataire agrégée par clé API en lecture seule)
- [ ] Audit de sécurité indépendant

## Programme pilote

Sygnx cherche des PME et des prestataires pour l'utiliser gratuitement en conditions réelles, en échange de
retours. Candidature : [ouvrir une issue](https://github.com/mond1-d3v/SIEM_Sygnx/issues/new) ou page
**Programme pilote** dans la console.

## Licence

[Functional Source License 1.1, Apache 2.0 Future License](LICENSE) (FSL-1.1-ALv2). Vous pouvez utiliser,
modifier et redistribuer Sygnx, y compris dans votre entreprise et pour vos clients, **sauf** pour en faire un
produit ou service concurrent. Chaque version passe automatiquement sous licence Apache 2.0 deux ans après sa
publication.

Les noms et logos de produits tiers affichés dans la console appartiennent à leurs propriétaires et servent
seulement à identifier les intégrations.

Conçu et développé par **Mondi XHARDA** ([mond1-d3v](https://github.com/mond1-d3v)).

---

### In English

Sygnx is a self-hosted SIEM for small and mid-sized companies without a security team, built around NIS2. One
server collects logs from Linux and Windows agents, syslog devices, Winlogbeat and 22 SaaS/cloud APIs; detects
SME-relevant threats with multi-rule matching and stateful correlation (thresholds, distinct counts, sequences);
provides server-side full-text search and incident management; and explains every alert in plain language with
the exact remediation command. Its **NIS2 crisis mode** (Article 23) qualifies an incident in two questions, runs
the legal clock (early warning 24 h, notification 72 h, final report one month), pre-fills each report, reminds the
team before every deadline, and exports **Ed25519-signed evidence packs** that an auditor can verify offline with a
40-line, dependency-free script. Logs stay on your network and there is no telemetry. Install with
`docker compose up -d`; run the tests with `npm test`. The interface is in French. Licensed under FSL-1.1-ALv2,
which converts to Apache 2.0 two years after each release.
