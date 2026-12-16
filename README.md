<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/logos/sygnx-wordmark-light.png"><img src="public/logos/sygnx-wordmark-dark.png" alt="Sygnx" height="72"></picture></p>

<h3 align="center">Voyez tout. Corrigez vite. Prouvez-le.</h3>

<p align="center">Plateforme SecOps / SIEM tout-en-un pour les PME et ETI : supervision des machines, score de sécurité,<br>
vulnérabilités, Active Directory, exposition externe, conformité NIS2 — avec des agents Linux et Windows déployés en un clic.</p>

<p align="center"><b>© 2026 Mondi XHARDA (<a href="https://github.com/mond1-d3v">mond1-d3v</a>)</b> · Logiciel propriétaire — tous droits réservés · <a href="LICENSE">Licence</a> · <a href="AUTHENTICITY.md">Certificat d'authenticité</a></p>

> **Statut : bêta en cours de développement (1.0.0-beta).** Le code est publié pour archivage et présentation ;
> il n'est pas sous licence libre. Toute réutilisation nécessite l'autorisation écrite de l'auteur.

![Vue d'ensemble](docs/screenshots/02-overview.png)

## Le produit

Sygnx réunit dans une seule console ce qui demande d'habitude un SIEM, un scanner de vulnérabilités, un outil d'audit
Active Directory et un tableur de conformité :

- **Supervision en direct** : inventaire, métriques CPU/RAM/disque/réseau, ports exposés, journaux de sécurité, threat hunting et tableaux de bord personnalisés.
- **Score de sécurité /100** avec les points à corriger, la commande exacte pour chaque correctif et la vérification automatique par l'agent.
- **Vulnérabilités** : mises à jour de sécurité en attente (KB, CVE, paquets), enrichies par le catalogue CISA KEV et le score EPSS.
- **Active Directory** : comptes à privilèges, Kerberoasting, AS-REP, délégations, LAPS, krbtgt, chemins d'attaque.
- **Exposition externe** : sous-domaines, ports, TLS, SPF/DMARC/DKIM — uniquement sur un domaine dont la propriété est prouvée.
- **Gouvernance** : conformité NIS2 / ANSSI / ISO 27001 / DORA, résilience rançongiciel, assurance cyber, rapport de direction.
- **Sécurité de la plateforme elle-même** : CSP stricte + Trusted Types, MFA TOTP obligatoire, cookies HttpOnly, anti-CSRF, journal d'audit chaîné SHA-256, agents en lecture seule sans exécution de commande arbitraire.

Deux espaces dans la même application :

- **Démo** (« Essayer la démo » sur l'écran de connexion) : données fictives complètes, rien n'est envoyé nulle part.
- **Espace réel** : connexion à un compte du serveur Sygnx (`server/`). Tous les tableaux partent **vides** et se remplissent avec ce que remontent les agents installés sur vos machines. Aucune donnée fictive n'y apparaît.

## Captures d'écran

| | |
|---|---|
| ![Connexion](docs/screenshots/01-login.png) **Connexion** | ![Agents](docs/screenshots/03-machines.png) **Agents & actifs** |
| ![Threat hunting](docs/screenshots/04-logs.png) **Threat hunting** | ![Tableaux de bord](docs/screenshots/05-dashboards.png) **Tableaux de bord** |
| ![Cartographie](docs/screenshots/06-topology.png) **Cartographie** | ![Posture](docs/screenshots/07-posture.png) **Posture & correctifs** |
| ![Exposition](docs/screenshots/08-exposure.png) **Exposition externe** | ![CVE](docs/screenshots/09-cves.png) **Vulnérabilités (CVE)** |
| ![AD](docs/screenshots/10-ad.png) **Active Directory** | ![Résilience](docs/screenshots/11-resilience.png) **Résilience rançongiciel** |
| ![Conformité](docs/screenshots/12-compliance.png) **Conformité NIS2** | ![Rapport](docs/screenshots/13-report.png) **Rapport de direction** |
| ![Scans](docs/screenshots/14-scans.png) **Scans** | ![Pentest](docs/screenshots/15-pentest.png) **Tests d'intrusion** |
| ![Hardening](docs/screenshots/16-hardening.png) **Hardening & IaC** | ![API](docs/screenshots/17-apis.png) **Santé des API** |
| ![Assurance](docs/screenshots/18-insurance.png) **Assurance cyber** | ![Connecteurs](docs/screenshots/19-connectors.png) **Connecteurs** |
| ![Catalogue](docs/screenshots/20-catalog.png) **Catalogue** | ![Audit](docs/screenshots/21-audit.png) **Accès & traçabilité** |
| ![Confiance](docs/screenshots/22-trust.png) **Confiance & tarifs** | ![Thème sombre](docs/screenshots/23-overview-dark.png) **Thème sombre** |

## Feuille de route

- [x] Console complète (24 pages), mode démo, thèmes clair et sombre
- [x] Serveur Node sans dépendance (SQLite, MFA, audit chaîné), agents Linux et Windows, déploiement en un clic
- [x] CVE (KEV/EPSS), audit AD, exposition externe vérifiée, sondes d'API, registre de pentest
- [ ] Connecteurs cloud et SSO (Entra ID, Okta, Google) côté serveur
- [ ] Notifications (e-mail, Slack, Teams), multi-organisation, haute disponibilité
- [ ] Audit de sécurité indépendant avant mise en production

## Installation avec Docker (recommandé)

### Sur une VM, depuis GitHub (pas à pas)

```bash
# 1. Docker (Debian / Ubuntu) — script officiel de Docker
curl -fsSL https://get.docker.com | sudo sh
# 2. Télécharger le projet (ou : bouton « Code › Download ZIP » sur GitHub, puis unzip)
git clone https://github.com/mond1-d3v/SIEM_Sygnx.git && cd SIEM_Sygnx
# 3. Console joignable depuis votre poste (réseau de test)
sed -i 's/^SYGNX_BIND=127.0.0.1/SYGNX_BIND=0.0.0.0/' .env
# 4. Construire et lancer : l'écran « SYGNX » et les identifiants s'affichent une fois prêt
sudo docker compose up
```

Ouvrez ensuite `http://<IP-de-la-VM>:8787` et connectez-vous avec l'identifiant et le mot de passe affichés. Arrêt : `Ctrl+C` ; relance en arrière-plan : `sudo docker compose up -d`, écran de démarrage : `sudo docker compose logs sygnx`.

### Installation standard

```bash
git clone https://github.com/mond1-d3v/SIEM_Sygnx.git && cd SIEM_Sygnx
docker compose up -d
docker compose logs sygnx      # écran de démarrage : adresse, identifiant, mot de passe initial aléatoire
```

- Toute l'infrastructure est dans un seul conteneur sans privilèges (console, API, agents à télécharger, récepteurs syslog), données persistantes dans le volume `sygnx-data`, système de fichiers en lecture seule, `no-new-privileges`, aucune capacité Linux.
- **Première connexion** : aucun mot de passe n'est publié. L'identifiant vient du `.env` (`SYGNX_ADMIN_LOGIN`) ; le mot de passe initial est **généré aléatoirement** au premier démarrage (ou repris de `SYGNX_ADMIN_PASSWORD` s'il est robuste) et affiché dans l'écran de démarrage. Sygnx exige ensuite un **nouveau mot de passe** et la **double authentification** ; le mot de passe initial est alors effacé et n'ouvre plus rien.
- Ports : console `8787` publiée **sur 127.0.0.1 uniquement** (HTTP) ; syslog `514` UDP/TCP et `6514` TLS sur toutes les interfaces (adresses autorisées uniquement). Accès réseau à la console : profil `https`. Tous réglables dans `.env`.
- **HTTPS automatique** : renseignez `SYGNX_DOMAIN` (et `SYGNX_PUBLIC_URL=https://…`, `SYGNX_TRUST_PROXY=1`) puis `docker compose --profile https up -d` (Caddy, certificat Let's Encrypt).
- **Test sur une VM** (Docker Engine + plugin compose, 2 Go de RAM, accès Internet pour la construction) : dans `.env`, `SYGNX_BIND=0.0.0.0`, puis `docker compose up` (l'écran de démarrage s'affiche directement) et ouvrez `http://<IP-de-la-VM>:8787` depuis votre poste. En HTTP sur une IP, la console reste utilisable (copie et empreintes du journal ont une solution de secours), mais les identifiants circulent en clair : réservez-le à un réseau de test.
- Mise à jour : `git pull && docker compose up -d --build` (les données sont conservées). Trivy s'installe depuis Plateforme › Services & mises à jour (copie gérée dans le volume).
- Un workflow GitHub Actions (`.github/workflows/docker.yml`) vérifie à chaque push la construction, l'état « healthy » et la première connexion.

## Lancer le projet

```bash
npm ci             # installation reproductible (scripts d'installation désactivés, voir .npmrc)
npm run dev        # http://localhost:5173
npm run build      # build de production dans dist/
npm run preview    # sert dist/ avec tous les en-têtes de sécurité : http://localhost:4173
npm run lint       # oxlint
npm audit          # vulnérabilités des dépendances
npm run server     # serveur Sygnx (API + agents) : http://127.0.0.1:8787 (sert aussi dist/)
```

En développement, `npm run dev` relaie `/api` et `/agent` vers `npm run server` (proxy Vite) : lancez les deux.

## Espace réel : mise en service

1. **Serveur.** `npm ci && npm run build`, puis `npm run server` (ou le service `deploy/sygnx.service` derrière `deploy/nginx.conf`). Au premier démarrage, un **code d'activation** s'affiche dans le terminal (ou `journalctl -u sygnx`) : ouvrez la console, « Activer mon compte », choisissez le mot de passe et enrôlez la double authentification (TOTP).
2. **Agents en 1 clic.** Agents & actifs › « Déployer un agent » : la console génère un jeton d'enrôlement (durée et nombre d'utilisations limités) et une commande **déjà configurée** (adresse du serveur + jeton) :
   - Linux (systemd, Debian/Ubuntu/RHEL/Fedora) : `curl -fsSL https://…/agent/install.sh | sudo SYGNX_URL=… SYGNX_TOKEN=… bash -s -- install`
   - Windows (PowerShell administrateur) : `$env:SYGNX_URL='…'; $env:SYGNX_TOKEN='…'; irm https://…/agent/install.ps1 | iex` (tâche planifiée SYSTEM)
   - Le même jeton sert pour plusieurs machines : variantes SSH (liste d'hôtes) et Ansible fournies dans la même fenêtre. La machine apparaît en moins d'une minute.
3. **Ce que les agents remontent** (lecture seule, aucune commande arbitraire) : inventaire, métriques, ports en écoute, contrôles de configuration (CIS), mises à jour en attente avec le détail KB/CVE/paquets, journaux de sécurité, et sur un contrôleur de domaine l'audit Active Directory. Les seules actions à distance sont `refresh`, `updates-check` et `logs-flush`.
4. **Sources externes (facultatives).** Flux publics CISA KEV et FIRST EPSS (seuls des identifiants CVE publics sont envoyés), sondes d'API (URLs que vous ajoutez), diagnostic d'exposition externe **uniquement** sur un domaine dont vous prouvez la propriété (TXT `_sygnx-challenge` ou fichier `.well-known/sygnx-verification.txt`).
5. **Veille vulnérabilités.** Catalogue CISA KEV complet (recherche, rançongiciels, échéances), score EPSS de FIRST pour toutes les CVE publiées (fichier quotidien), CVSS officiel de la NIST NVD (API 2.0, mis en cache ; secours CVE.org). Sans clé, la NVD limite à 5 requêtes / 30 s : définissez `SYGNX_NVD_KEY` (gratuite) pour aller ~10× plus vite.
6. **Trivy.** Analyse d'images de conteneurs (sans Docker, téléchargement direct du registre) et des fichiers IaC (Dockerfile, Kubernetes, Terraform…), enrichie KEV/EPSS/CVSS. Installer Trivy sur le serveur (`apt install trivy`, script officiel, ou `winget install AquaSecurity.Trivy`) ; chemin personnalisé : `SYGNX_TRIVY`.
7. **Test web OWASP Top 10 (2025).** Tests d'intrusion › « Test applicatif web » : ~60 requêtes non destructives (en-têtes, TLS, fichiers sensibles, CORS, cookies, XSS réfléchi par marqueur inoffensif, erreurs SQL, bibliothèques obsolètes, SRI…), **uniquement** sur un domaine vérifié et après attestation d'autorisation, tracé dans le journal.
8. **Canaux d'alerte.** Paramètres › Notifications : e-mail (SMTP avec TLS ou STARTTLS, certificat vérifié), Teams, Slack, Mattermost, Discord ou webhook signé (HMAC-SHA256). Identifiants chiffrés, message de test avant enregistrement, envoi des nouvelles alertes toutes les 30 s. **Modèles personnalisables** : HTML pour l'e-mail (scripts, formulaires, iframes et `javascript:` refusés), Markdown pour les messageries, variables `{{titre}}`, `{{#alertes}}…{{/alertes}}`, aperçu isolé (iframe sandbox), retour au modèle par défaut en un clic.
9. **Comptes.** Accès & traçabilité › Comptes & accès : invitation (code à usage unique 72 h), rôle, désactivation (jamais de suppression depuis la console), réinitialisation mot de passe + MFA, fermeture des sessions, revue périodique des accès (90 j, figée dans le journal), journal d'audit filtrable et exportable (CSV avec empreintes). En ligne de commande : `npm run user:invite -- <login> "<Nom>" [admin|user]` affiche un code d'activation (la personne choisit son mot de passe et enrôle son TOTP via « Activer mon compte ») ; `npm run user:delete -- <login>` supprime un compte (le dernier administrateur est protégé).

10. **Clé NVD.** Proposée dans l'assistant de démarrage (étape facultative) et dans Plateforme › Services & mises à jour : la clé est testée auprès de la NVD puis chiffrée en base (`SYGNX_NVD_KEY` reste prioritaire).
11. **Services & mises à jour.** Version de Sygnx et des outils du serveur (Trivy, base Trivy, flux KEV/EPSS) ; bouton « Mettre à jour » après confirmation, tracé dans le journal. Trivy est téléchargé depuis la publication officielle GitHub, empreinte SHA-256 vérifiée, retour à l'ancienne version en cas d'échec.

12. **Sources de journaux** (Plateforme › Sources de journaux). **Syslog** : récepteurs UDP, TCP (RFC 6587) et TLS (RFC 5425), formats RFC 3164 / 5424 / FortiGate ; seules les adresses autorisées sont acceptées, les autres sont signalées. Ports par défaut 5514 / 6514 (`SYGNX_*` non requis, réglage dans la console ; sous Linux, rediriger 514 → 5514). Fiches prêtes à copier : FortiGate, pfSense/OPNsense, Cisco, MikroTik, UniFi, Stormshield, Palo Alto, rsyslog, ESXi, NAS. **Filebeat / Winlogbeat** (7.17 à 9.x) : Sygnx se présente comme un point d'entrée Elasticsearch (`/api/ingest/elastic`, `_bulk` gzip) ; une clé d'API par source, affichée une fois, configuration YAML générée.
13. **HTTPS en production** (Paramètres › Domaine & HTTPS). Trois méthodes expliquées dans la console : Caddy (Let's Encrypt automatique, recommandé), nginx + certbot (`deploy/nginx.conf`), ou import d'un certificat PEM (vérifié : correspondance clé, dates, nom de domaine ; clé chiffrée en base, renouvellement à chaud). Variables : `SYGNX_PUBLIC_URL`, `SYGNX_TRUST_PROXY=1` derrière un proxy, `SYGNX_TLS_CERT` / `SYGNX_TLS_KEY` pour des fichiers.
14. **Conformité & documents** (Paramètres › Conformité & documents). Seuls les référentiels activés (NIS2, hygiène ANSSI, ISO 27001, DORA) apparaissent dans l'onglet Conformité. L'identité de l'organisation (raison sociale, adresse, SIRET, signataire, classification) est reprise en en-tête de tous les documents PDF/HTML, avec référence unique, bloc « Visa et approbation » et pied de page paginé.

15. **Paramètres réellement appliqués** (Paramètres). *Règles & alertes* : seuil d'alerte, déduplication des notifications, règles intégrées activables avec niveau ajustable, règles de l'organisation (expressions régulières vérifiées contre le ReDoS, test sur les derniers événements). *Rétention* : durées par type de donnée, purge horaire, gel légal, aperçu et purge manuelle (le journal d'audit n'est jamais purgé). *Scans* : créneau hors heures de bureau, planification du diagnostic d'exposition et du test web (attestation requise), exclusions. *Pentest* : créneau de lancement, nombre de requêtes, pause, délai, sondes d'injection, chemins exclus. Chaque modification est tracée (avant → après).
16. **Connecteurs.** Collecte par API (Okta, Entra ID / Microsoft 365, Defender, Azure, AWS CloudTrail, Google Cloud, GitHub, GitLab, Cloudflare, CrowdStrike, SentinelOne, Bitwarden, Auth0, Keycloak, JumpCloud, Proxmox, Nutanix, Tenable, Qualys, DigitalOcean, Oracle Cloud, Scaleway), webhooks entrants authentifiés (jeton ou signature HMAC : Kubernetes, Bitbucket, Jenkins, Terraform Cloud, AWX, Docker Hub, Backblaze, GitHub, GitLab), tickets (Jira, ServiceNow, Zendesk, PagerDuty, Opsgenie). Secrets chiffrés, test avant enregistrement, HTTPS uniquement, collecte suspendable.
17. **Catalogue.** L'agent installe des outils sur liste blanche : Suricata, Fail2ban, CrowdSec, Lynis, auditd, ClamAV, rkhunter, mises à jour automatiques, Node Exporter, Zabbix Agent 2, Nmap, Gitleaks (paquets officiels de la distribution, par un service root dédié, l'agent restant sans privilèges) ; Sysmon (signature Microsoft vérifiée), durcissement Defender et stratégie d'audit sous Windows. Les alertes Suricata, les bannissements Fail2ban et les événements Sysmon remontent dans le SIEM. Agents ≥ 1.1.0.

### Versions de Sygnx

Numérotation `vX.Y.Z` : **Z** = mise à jour mineure (v1.0.x), **Y** = mise à jour majeure (v1.x.0), **X** = refonte complète (vx.0.0). La version vient de `package.json` (serveur et console).
Pour publier une version : passer `version` dans `package.json`, compléter `CHANGELOG.md`, puis créer une **publication GitHub** `vX.Y.Z` (les notes de la publication s'affichent dans la console). Chaque serveur Sygnx vérifie toutes les 6 h et affiche un bandeau « nouvelle version disponible » avec les instructions (installation classique ou Docker). Dépôt privé ou autre source : `SYGNX_UPDATE_URL` = URL d'un manifeste JSON `{ "version", "name", "date", "notes", "url" }`.

**Démo.** La démo ne contacte jamais le serveur (aucun appel `/api`) : toutes les analyses (domaine, image, CVE, test web, fichiers IaC) y renvoient des résultats inventés, signalés comme tels, quelle que soit la cible saisie.

| Variable | Défaut | Rôle |
|---|---|---|
| `SYGNX_HOST` / `SYGNX_PORT` | `127.0.0.1` / `8787` | Adresse d'écoute |
| `SYGNX_PUBLIC_URL` | — | URL publique HTTPS mise dans les commandes d'installation des agents |
| `SYGNX_DATA` | `server-data` | Base SQLite, clés, flux KEV/EPSS (droits 700) |
| `SYGNX_DIST` / `SYGNX_AGENT_DIR` | `dist` / `agent` | Fichiers servis |
| `SYGNX_TLS_CERT` / `SYGNX_TLS_KEY` | — | HTTPS natif (sinon derrière nginx) |
| `SYGNX_TRUST_PROXY` | `0` | `1` derrière nginx (`X-Forwarded-For/Proto`) |
| `SYGNX_AGENT_INTERVAL` | `30` | Intervalle de rapport des agents (s) |
| `SYGNX_METRICS_DAYS` / `SYGNX_EVENTS_DAYS` | `7` / `90` | Rétention |
| `SYGNX_IDLE_MIN` / `SYGNX_MAX_SESSION_H` | `30` / `12` | Expiration des sessions |
| `SYGNX_ALLOW_HTTP_AGENTS` | `0` | `1` = agents en HTTP (test local uniquement) |
| `SYGNX_NVD_KEY` | — | Clé API NVD (CVSS plus rapide) |
| `SYGNX_TRIVY` | auto | Chemin de l'exécutable Trivy |
| `SYGNX_RELEASES_REPO` | `mond1-d3v/SIEM_Sygnx` | Dépôt GitHub dont les publications annoncent les nouvelles versions |
| `SYGNX_UPDATE_URL` | — | Manifeste JSON de version (remplace GitHub) |
| `SYGNX_UPDATE_CHECK` | `1` | `0` = ne jamais vérifier les nouvelles versions |
| `SYGNX_DOCKER` | auto | `1` = instructions de mise à jour Docker (détecté via `/.dockerenv`) |

Désinstaller un agent : `sudo sygnx-agent uninstall` (Linux) ou `sygnx-agent.ps1 uninstall` (Windows) ; révoquez-le aussi dans la console.

## Pages

| Section | Page | Contenu |
|---|---|---|
| — | Connexion | SSO (Microsoft Entra ID, Okta, Google) ou compte local + code 2FA |
| Supervision | Vue d'ensemble | KPI, score de sécurité, CPU/RAM/GPU/disque du parc en direct, trafic réseau, événements sur 24 h, alertes, comptes |
| | Agents & actifs | Grille ou liste, métriques en direct, fiche détaillée (performances, scans subis, vulnérabilités) |
| | Threat hunting | Recherche, filtres, flux en direct, champs cliquables, explication « En clair » de chaque log |
| | Tableaux de bord | Dashboards personnalisés façon Graylog : widgets (compteur, courbe, histogramme, top N, jauge, répartition), requêtes, filtres |
| | Cartographie | Schéma de l'infrastructure (zones, VLAN, Proxmox, vSphere, VPN, cloud), calques logique / physique / risques |
| Sécurité | Score & correctifs | Score /100, historique, points à corriger, correctif en un clic (utilisateur avec mot de passe, root avec mot de passe + 2FA) |
| | Vulnérabilités (CVE) | CVSS, EPSS, CISA KEV, machines touchées, correctif |
| | Scans | Créer, modifier, supprimer ; vue par scan (nombre de machines) et vue par machine (historique) |
| | Pentest | Démo : chaîne d'attaque MITRE ATT&CK et lancement en 3 étapes. Espace réel : registre des campagnes (preuve de conformité) |
| | Hardening & IaC | Dockerfile, compose, Kubernetes, Terraform : diff des correctifs (Trivy, Hadolint, Kubescape, Checkov) |
| | Santé des API | Latence p50/p95, disponibilité, TLS, note, compte rendu avec recommandations |
| Plateforme | Catalogue | Installation en un clic, services officiels ou communautaires, proposition de service aux admins |
| | Connecteurs | Active Directory, Proxmox, vSphere, AWS, Azure, GCP, Kubernetes, Okta, pfSense, GitLab/GitHub, Slack/Teams |
| | Accès & traçabilité | Connexions avec privilège ; un admin voit tous les comptes, un utilisateur ne voit que ses propres actions |
| | Paramètres | Un onglet par fonctionnalité (sécurité & accès, utilisateurs & rôles, agents, règles, rétention, notifications, scans, vulnérabilités, pentest, correctifs, IaC, API, cartographie, abonnement), recherche, suivi des modifications |

## Sécurité

CSP stricte avec Trusted Types, en-têtes HTTP durcis, session à expiration, stockage local validé, configuration nginx de production : voir **[SECURITY.md](SECURITY.md)**.

## Stack

React 19, TypeScript, Vite. Couleurs neutres : échelle Slate de [Radix Colors](https://www.radix-ui.com/colors). Typographie : Inter et JetBrains Mono, embarquées hors ligne. Les graphiques sont en SVG maison, sans dépendance.

## Logos

Tous les logos de produits sont des **logos officiels** :
- **Logos en SVG** : jeux Iconify (`logos`, `devicon`, `vscode-icons`) et Simple Icons, extraits dans `src/assets/logos.ts` par `node scripts/build-logos.cjs`.
- **Outils de sécurité absents de ces jeux** (Wazuh, Suricata, CrowdSec, Greenbone, Fail2ban, Nmap, Hadolint, Kubescape, Anchore, Lynis, Nuclei, Gitleaks, PingCastle, TrueNAS) : logo officiel de l'organisation, dans `public/logos/`.

Avant une diffusion commerciale, vérifier les conditions d'usage de chaque marque.

## Arborescence

```
src/
  data/mock.ts        données de la démo (tableaux vides dans l'espace réel)
  data/remote.ts      espace réel : instantané de l'API rechargé toutes les 15 s
  live.ts             simulateur temps réel (démo)
  components/ui.tsx   design system : cartes, jauges, graphiques, modales, toasts
  components/machine.tsx
  assets/logos.ts     logos officiels (généré)
  security/           session (expiration) et accès sûr au stockage
  components/meta.ts  couleurs et métadonnées partagées
  components/toast.ts notifications
  store.ts            période globale, navigation
  pages/*.tsx         une page par section
  styles.css          thèmes clair et sombre (variables CSS)
security-headers.ts   en-têtes HTTP et CSP (source unique)
server/               serveur Sygnx (API, authentification, agents, sondes, flux CVE)
agent/linux, agent/windows   agents de collecte (lecture seule)
deploy/               nginx.conf et sygnx.service (production)
docs/screenshots/     captures d'écran
```

## Propriété et authenticité

Sygnx est conçu et développé par **Mondi XHARDA (mond1-d3v)**. Chaque fichier source porte la mention de copyright,
l'application affiche les crédits (connexion, menu, page Confiance) et [AUTHENTICITY.md](AUTHENTICITY.md) contient
l'empreinte SHA-256 de chaque fichier et l'empreinte globale de l'œuvre. Vérifier une copie :

```bash
node scripts/authenticity.cjs --verify
```

© 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Voir [LICENSE](LICENSE).
