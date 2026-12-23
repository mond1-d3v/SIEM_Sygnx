# Journal des versions de Sygnx

Numérotation `vX.Y.Z` : Z = mise à jour mineure, Y = mise à jour majeure, X = refonte complète.

## v1.4.1 — 23/12/2026

Corrections après retours sur la 1.4.0.

**Rôles et droits appliqués par le serveur**
- 6 rôles au lieu de 2 : Administrateur, Analyste sécurité, Administrateur systèmes, Opérateur, Auditeur,
  Direction (lecture seule). Le serveur vérifie le droit à chaque appel d'API : incidents, détection et réponse,
  agents et sources, journal de tous, administration.
- Le rôle se choisit à l'invitation et se change dans Traçabilité › Comptes. Le changement ferme les sessions du
  compte. Les comptes « utilisateur » existants deviennent « Opérateur », sans perdre de droits.
- Paramètres › Rôles et droits : matrice des rôles et aperçu « voir en tant que » pour les administrateurs.
- Un test de bout en bout parcourt toutes les routes à droit et vérifie que chaque rôle sans le droit reçoit 403.

**Photos de profil**
- 20 portraits (dirigeant, analyste SOC, administrateur systèmes, conformité, juridique…). Chacun choisit le sien dans
  Mon profil. Il est enregistré sur le serveur et visible par les autres comptes.

**Rapport de direction refait**
- Un seul document, identique à l'écran et en PDF A4 : en-tête, verdict en une phrase, indicateurs, risques
  principaux, décisions à valider (validée / reportée, responsable, échéance), évolution, actions, visa.
- Plus de valeurs trompeuses : un indicateur sans données affiche « Non évalué » avec la raison. Exemple : plus de
  « 100/100 » Active Directory sans contrôleur supervisé. Le panel sectoriel fictif n'apparaît plus qu'en démo.

**Vue d'ensemble refaite**
- Nouveau bandeau (score, verdict, tendance, accès aux correctifs), 4 tuiles chiffrées cliquables, accès rapide.
  La carte « Couverture » est retirée de la vue d'ensemble (elle reste dans l'assistant de démarrage).

**Température des machines**
- Les agents Linux (capteurs hwmon / thermal) et Windows (WMI) remontent la température du processeur. Elle est
  affichée dans Agents & actifs. Une alerte se déclenche au franchissement de 85 °C (élevée) et de 95 °C (critique).
  Sur une machine virtuelle, un conteneur ou WSL, aucun capteur n'est exposé : la raison est affichée.

**Divers**
- Logo de démarrage de la console redessiné en demi-blocs, adapté à la largeur du terminal.
- Exposition externe : pas à pas pour prouver la propriété d'un domaine par enregistrement DNS TXT, sans certificat
  ([docs/verification-domaine.md](docs/verification-domaine.md)).
- Sauvegardes : le téléchargement unique est garanti même en cas de requêtes simultanées. Le fichier est retiré avant
  l'envoi.

## v1.4.0 — 22/12/2026

**Correctifs vérifiés jusqu'au verdict**
- « J'ai corrigé : revérifier » ouvre une fenêtre qui suit la revérification réelle de l'agent jusqu'au verdict :
  coche animée si le contrôle passe, croix animée sinon, avec la cause remontée par l'agent et les commandes à lancer.
- « Déployer un agent » ouvre bien la fenêtre de déploiement depuis Agents & actifs.
- Cartographie : changer le nom ou l'adresse IP d'une machine les change vraiment sur la machine (agents 1.3.0 et
  plus, code de double authentification, retour automatique si la machine ne joint plus Sygnx).

**Détection et données**
- Règles Sigma : paquet SigmaHQ et import de règles ; export ECS (Elastic Common Schema).
- Pays et réputation des adresses IP, consultés localement (bases téléchargées, aucune adresse envoyée).
- Indicateur de couverture sur la vue d'ensemble : sept domaines mesurés sur les données reçues ces 7 derniers jours
  (postes, vulnérabilités, authentifications, processus, réseau, cloud, exposition), chaque angle mort avec son action.
- Assistant de démarrage : la première analyse suit le compte rendu de chaque agent (au lieu d'une attente fixe) ;
  « première valeur en N min » chronométrée de la création du compte aux premiers constats.

**Preuves et conformité**
- Horodatage RFC 3161 des dossiers de preuves (DigiCert par défaut, autorité au choix, qualifiée eIDAS possible),
  vérifiable dans le navigateur et par `scripts/verify-evidence.mjs`.
- Scellement quotidien des journaux : empreinte chaînée de chaque jour, lots signés Ed25519, horodatés et chaînés ;
  « Vérifier l'intégrité » distingue une altération d'une purge de rétention.
- Pseudonymisation RGPD (désactivée par défaut) des comptes, e-mails et, en option, adresses IP après un délai ;
  jamais en gel légal, sur un incident ouvert ou sur un jour au scellé non conforme ; levée tracée avec motif.
- Archivage froid vers un stockage S3 compatible (OVHcloud, Scaleway, AWS, MinIO) : NDJSON ECS compressé, manifeste
  d'empreintes ; tant qu'il est actif, la rétention ne supprime que ce qui est archivé.

**Accès et intégrations**
- SSO OpenID Connect (Entra ID, Google Workspace, Okta, Keycloak) avec PKCE, liaison au navigateur, rôles par
  groupes ; enrôlement de la double authentification pour les comptes créés par SSO.
- Clés API (lecture seule ou incidents) et description OpenAPI.
- Réponse active encadrée : blocage d'une adresse IP par CrowdSec sur décision humaine, garde-fous (adresses
  internes, la vôtre, celles des agents), plafond horaire, levée ciblée, tout tracé.
- Vue prestataire « Organisations clientes » : une console par client, résumés agrégés par clé API en lecture seule.
- Rapport hebdomadaire par e-mail et messagerie ; sauvegarde et restauration en un clic.

**Publication**
- Paquets .deb et .rpm de l'agent Linux (enrôlement à l'installation, mise à jour sans réenrôlement), image
  multi-architecture sur ghcr.io avec SBOM et provenance SLSA, SBOM CycloneDX, tout signé avec cosign
  (workflow `release.yml`, vérification décrite dans SECURITY.md).
- Documents PDF et HTML remis en page ; logo Sygnx en art ASCII à l'écran de démarrage.

**Corrections**
- Un code de double authentification erroné ne déconnecte plus de la console.
- Démarrage sur une base contenant des événements mais pas de compteurs horaires (mise à niveau) : le serveur
  plantait, il reconstruit désormais les compteurs.
- La démo ne montre plus de réglages « prévus » sans effet ; la liste des connexions sortantes de la page Confiance
  est complète.

## v1.3.0 — 22/12/2026

**Mode crise NIS2 (article 23)**
- Qualification d'un incident en 30 secondes (critères de l'article 23 §3) depuis sa fiche. Déclaré « important »,
  il lance le chrono légal : alerte précoce sous 24 h, notification sous 72 h, rapport final un mois après la
  notification. La date de prise de connaissance est figée (les échéances en dépendent).
- Rapports pré-remplis pour chaque étape (PDF à l'en-tête de l'organisation, ou Markdown) : description,
  indicateurs de compromission, systèmes touchés, chronologie extraite de Sygnx, mesures prises ; les champs
  manquants sont signalés « À compléter ».
- Suivi des envois (date, référence attribuée par l'autorité), étapes dans l'ordre, clôture au rapport final.
- Relances automatiques sur les canaux de notification (Slack, Teams, e-mail…) 6 h et 1 h avant chaque échéance,
  puis en cas de retard. Compte à rebours permanent dans la barre de la console.
- Nouvelle page « Crise NIS2 · art. 23 » : toutes les déclarations et leurs échéances.

**Dossiers de preuves signés**
- Export d'un incident en dossier JSON signé en Ed25519 (clé propre à l'installation, chiffrée au repos) :
  incident, alertes (empreinte SHA-256 de chacune), chronologie, déclaration NIS2, entrées du journal d'audit
  liées et état de la chaîne d'audit.
- Vérifiable sans Sygnx : dans le navigateur (page Crise NIS2, rien n'est envoyé) ou avec
  `scripts/verify-evidence.mjs` (Node, sans dépendance ni réseau). Empreinte de la clé à communiquer aux auditeurs.

**Sécurité**
- Nouvelle suite d'attaques de bout en bout sur le vrai serveur (`test/http.e2e.test.ts`) : les 116 routes sans
  session, CSRF, origine étrangère, traversée de chemins, injections SQL et FTS, corps géants, force brute,
  escalade de privilèges, falsification des dossiers de preuves, et fuzzing de toutes les routes authentifiées.
- Corrigé : une recherche contenant un octet NUL provoquait une erreur interne (500) ; les erreurs de syntaxe
  plein texte renvoient désormais 400.
- Corrigé : les webhooks entrants lisaient jusqu'à 8 Mo de corps avant de vérifier l'authentification ; une
  requête sans jeton ni signature est désormais refusée immédiatement, avec une limite par adresse.
- Intégration continue : audit des dépendances (`npm audit`) à chaque envoi.

**Interface**
- Charte resserrée : un seul bleu d'accent, neutres ardoise, couleur réservée aux états ; plus de dégradés
  décoratifs ni de halos ; séries de graphiques en nuances de bleu.
- Produits sans logo officiel : monogramme neutre au lieu d'une tuile en dégradé.
- Démo : chiffres des agents identiques partout (vue d'ensemble, menu, Agents & actifs) ; identifiants des
  machines corrigés (affichaient « 000 ») ; noms de machines sur une ligne.

## v1.2.1 — 17/12/2026

- Cartographie de retour dans l'espace réel : machines remontées par les agents, une zone par site, et
  « où ça coince » d'un coup d'œil — machines avec incident ouvert cerclées de rouge avec leur nombre
  d'incidents, machines hors ligne grisées, compteur par zone, bandeau « machines à regarder », incidents
  ouverts dans la fiche de la machine.
- Enrôlement des agents : un refus est expliqué (HTTPS requis, jeton invalide, trop de tentatives, serveur
  injoignable) au lieu d'un « jeton invalide » trompeur ; la console prévient avant la copie qu'une commande
  sera refusée quand elle est en HTTP. Agents 1.2.1.

## v1.2.0 — 17/12/2026

Repositionnement : l'outil NIS2 des PME sans équipe sécurité.

**Détection**
- Plusieurs règles par événement : la plus grave est retenue, les autres restent visibles.
- Moteur de corrélation : force brute Windows et SSH, password spraying, connexion réussie après une série
  d'échecs, verrouillages répétés ; fenêtres glissantes et déduplication.
- Nouvelles règles : RDP depuis Internet, suppression des clichés instantanés (T1490), PowerShell encodé,
  journal système effacé, Defender désactivé, tâche planifiée créée, mot de passe réinitialisé.
- Chaque règle a son explication « en clair » : ce qui s'est passé, pour vous, quoi faire, commande, vérification.

**Recherche et incidents**
- Recherche côté serveur sur tout l'historique (index plein texte FTS5, alias ECS, pagination, histogramme) ;
  statistiques pré-agrégées par heure et index composites pour le tableau de bord.
- Page Incidents : regroupement par machine et technique, statut, responsable, commentaires, chronologie, export.

**Agents 1.2.0**
- Empreinte SHA-256 de chaque script affichée à côté des commandes d'installation, avec une variante qui
  télécharge, vérifie l'empreinte puis exécute (bash et PowerShell 5.1).
- Windows : ouvertures de session RDP, lignes de commande suspectes (filtrées sur la machine), tâches planifiées,
  réinitialisations de mot de passe, journal effacé, Defender désactivé.

**Honnêteté du produit**
- Licence FSL-1.1-ALv2 (Apache 2.0 au bout de deux ans) à la place de la licence propriétaire.
- Espace réel limité aux pages alimentées par de vraies données ; les autres restent dans la démo.
- Réglages sans effet marqués « Prévu » ; tarifs publics et onglet Abonnement retirés ; « Confiance & tarifs »
  devient « Programme pilote » avec la liste exhaustive des connexions sortantes.
- Mentions de copyright par fichier et certificat d'authenticité retirés.

**Qualité**
- 49 tests `node:test` (syslog, règles, corrélation, langage de recherche, intégration, primitives de sécurité)
  avec des événements anonymisés ; intégration continue GitHub Actions.
- `server/drivers.ts` découpé en modules ; README et SECURITY.md réécrits.
- Écran de démarrage du serveur redessiné : logo en points à traits doubles avec ombre portée.

## v1.1.0 — 16/12/2026

- Installation Docker : `docker compose up -d` construit et lance tout Sygnx (conteneur sans privilèges, volume de données, syslog, HTTPS automatique facultatif avec Caddy), écran de démarrage « SYGNX » en points adapté à la largeur du terminal.
- Première connexion : identifiant du `.env`, mot de passe initial aléatoire affiché au démarrage (aucun mot de passe publié), changement de mot de passe et double authentification obligatoires ; console publiée sur 127.0.0.1 par défaut, HTTPS pour l'accès réseau.
- Paramètres Règles & alertes, Rétention, Scans et Pentest réellement appliqués par le serveur (règles personnalisées, purge, créneaux, limites du test web).
- Connecteurs opérationnels : collecte par API, webhooks entrants authentifiés, création de tickets.
- Catalogue réel : installation d'outils de sécurité par l'agent (liste blanche), suivi par machine ; agents Linux et Windows 1.1.0.
- Nouvelles détections : alertes Suricata, bannissements Fail2ban, Sysmon, Hyper-V.

## v1.0.0 — 16/12/2026

Première version numérotée.

- Sources de journaux : récepteurs syslog UDP/TCP/TLS avec liste d'équipements autorisés, Filebeat et Winlogbeat (point d'entrée compatible Elasticsearch), fiches de configuration par équipement.
- Domaine & HTTPS : adresse publique, import de certificat vérifié (renouvellement à chaud), guides Caddy et nginx.
- Notifications : canal e-mail SMTP, modèles de messages personnalisables (HTML / Markdown) avec aperçu isolé.
- Accès & traçabilité : gestion complète des comptes, sessions, invitations, revue périodique des accès, journal d'audit filtrable et exportable.
- Conformité : référentiels activables dans les paramètres ; documents officiels avec en-tête de l'organisation, référence, classification et visa.
- Catalogue et connecteurs recentrés : retrait des SIEM tiers et des applications métier, statut honnête de chaque intégration.

- Console SecOps (SIEM, posture, vulnérabilités, exposition externe, Active Directory, conformité) et démo isolée, sans aucun appel au serveur.
- Serveur Node sans dépendance, comptes avec double authentification obligatoire, journal d'audit chaîné.
- Agents Linux et Windows, déploiement en un clic.
- Veille vulnérabilités : CISA KEV complet, FIRST EPSS, CVSS officiel NVD (clé API facultative depuis l'assistant).
- Trivy : analyse d'images de conteneurs et de fichiers IaC.
- Test web OWASP Top 10 (2025) sur domaine vérifié.
- Canaux d'alerte Slack, Teams, Mattermost, Discord, webhook signé.
- Services & mises à jour : mise à jour des outils en un clic, bandeau de nouvelle version.
