# Journal des versions de Sygnx

Numérotation `vX.Y.Z` : Z = mise à jour mineure, Y = mise à jour majeure, X = refonte complète.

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
