<!-- © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md. -->
# Journal des versions de Sygnx

Numérotation `vX.Y.Z` : Z = mise à jour mineure, Y = mise à jour majeure, X = refonte complète.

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
