// Textes des bulles d'aide « ? » : à quoi sert chaque outil, en une ou deux phrases sans jargon.

/** Une page de la console : à quoi elle sert. */
export const PAGE_HELP: Record<string, string> = {
  machines: "Inventaire de toutes les machines surveillées (serveurs, postes, hyperviseurs, pare-feu). Un agent est le petit programme installé sur chaque machine qui remonte ses journaux et son état.",
  logs: "Fouillez tout l'historique des journaux pour trouver une attaque passée inaperçue. Tapez du texte libre ou des filtres (host:srv01, level>=10, source.ip:1.2.3.4), puis ouvrez un événement : Sygnx explique ce qui s'est passé, quoi faire et comment vérifier.",
  incidents: "Les alertes graves sont regroupées en incidents par machine et par technique d'attaque. Prenez un incident en charge, commentez, passez-le à Résolu ou Faux positif : chaque étape est horodatée et tracée dans le journal d'audit, ce qui sert de preuve de traitement (NIS2).",
  dashboards: 'Des vues prêtes à l’emploi sur un sujet précis (authentifications, pare-feu, Windows…), pour suivre une tendance sans écrire de requête.',
  topology: 'La carte de votre parc : zones réseau (une par site au départ), machines et liens. Les machines avec un incident ouvert sont cerclées de rouge, celles hors ligne grisées, et le bandeau du haut liste ce qui est à regarder en premier. Glissez, renommez et regroupez librement : la disposition est enregistrée.',
  posture: 'Votre note de sécurité sur 100 et la liste des points à corriger, classés par gain de points. Chaque correctif est simulé avant d’être appliqué et peut être annulé.',
  exposure: 'Ce qu’un attaquant voit de vous depuis Internet : sous-domaines, ports ouverts, certificats, configuration de la messagerie. Seuls les domaines dont vous prouvez la propriété sont analysés.',
  cves: 'Les failles connues (CVE) présentes sur vos machines. Le catalogue KEV de la CISA signale celles qui sont réellement exploitées par des attaquants : ce sont les premières à corriger.',
  ad: 'Audit de l’annuaire Active Directory : comptes à privilèges, mots de passe faibles, délégations dangereuses et chemins qu’un attaquant pourrait suivre pour devenir administrateur du domaine.',
  resilience: 'Votre capacité à repartir après un rançongiciel : sauvegardes hors ligne, immuabilité, tests de restauration et temps de reprise de chaque service critique.',
  scans: 'Analyses programmées de vos machines : vulnérabilités (OpenVAS), découverte réseau (Nmap), conformité (Lynis), images de conteneurs (Trivy), secrets oubliés.',
  pentest: 'Contrôle non destructif de la configuration de vos sites (en-têtes, TLS, cookies, fichiers exposés), uniquement sur un domaine vérifié, et registre des tests d’intrusion menés par votre équipe ou votre prestataire.',
  hardening: 'Analyse des fichiers d’infrastructure (Dockerfile, Kubernetes, Terraform) pour trouver les mauvaises configurations avant qu’elles n’arrivent en production.',
  apis: 'Disponibilité, temps de réponse et sécurité (TLS, en-têtes, authentification) de vos API exposées.',
  compliance: 'Où vous en êtes face à NIS2, à l’hygiène ANSSI, à ISO 27001 et à DORA. Les preuves sont calculées à partir de l’état réel de votre parc, puis exportables pour un auditeur.',
  insurance: 'Le questionnaire que posent les assureurs cyber, prérempli avec vos données réelles. Il vous montre les réponses qui font monter la prime ou refuser le contrat.',
  report: 'Une synthèse d’une page pour la direction : score, risques majeurs, progrès du mois et comparaison avec des entreprises comparables. Imprimable en PDF.',
  catalog: 'Les outils de sécurité que l’agent Sygnx installe sur vos machines (paquets officiels de la distribution, binaires signés Microsoft), les fonctions déjà intégrées à Sygnx et les produits tiers à relier par un connecteur. Chaque installation est tracée et son résultat consultable.',
  sources: 'Tout ce qui envoie des journaux à Sygnx : agents Sygnx, équipements réseau en syslog (UDP, TCP, TLS), Filebeat et Winlogbeat. Seules les sources déclarées sont acceptées.',
  services: 'Version de Sygnx et des outils de votre serveur (Trivy, bases de vulnérabilités, clé NVD). Mise à jour en un clic, après confirmation, tracée dans le journal.',
  connectors: 'Les intégrations de Sygnx avec vos outils. « API » : Sygnx lit les journaux de l’outil avec un jeton en lecture seule. « Webhook » : l’outil envoie ses événements à Sygnx (URL + jeton secret). « Tickets » : une alerte élevée ouvre un ticket. « Via syslog » / « Via l’agent » : l’équipement envoie ses journaux. « Bientôt » : intégration prévue, rien n’est collecté.',
  audit: 'Qui s’est connecté, d’où, et ce que chacun a fait dans la console. Le journal est chaîné cryptographiquement : une ligne modifiée ou supprimée se voit immédiatement.',
  settings: 'Réglages de l’organisation, de la sécurité des comptes, de la collecte, des alertes et de la rétention. Les valeurs imposées par la politique de sécurité sont verrouillées.',
  trust: 'Le programme pilote, où vont vos données, ce que l\'agent peut et ne peut pas faire, et comment Sygnx se protège lui-même.',
};

/** Termes et indicateurs utilisés dans la console. */
export const TERM_HELP = {
  score: 'Note globale de 0 à 100 calculée à partir des points de configuration, des mises à jour, des ports exposés et des identités. Chaque correctif appliqué fait monter la note.',
  agents: 'Nombre de machines dont l’agent remonte bien ses données. Un agent déconnecté ne protège plus sa machine : à vérifier en priorité.',
  critAlerts: 'Alertes de niveau 15 et plus : comportement très probablement malveillant (exécution de malware, élévation de privilèges, exfiltration…).',
  kev: 'KEV (Known Exploited Vulnerabilities) : liste publiée par la CISA des failles activement exploitées. Les agences américaines doivent les corriger rapidement ; c’est un bon repère de priorité.',
  eps: 'Nombre d’événements de journal reçus chaque seconde par Sygnx. Une chute brutale peut signaler une machine ou un agent qui ne remonte plus rien.',
  ruleLevel: 'Chaque règle de détection a un niveau de 0 à 15 selon la gravité de ce qu’elle repère. Plus le niveau est haut, plus il faut réagir vite.',
  modules: 'Raccourcis vers les grandes fonctions de la plateforme, regroupées par domaine.',
  photoSync: 'Sygnx peut reprendre la photo de chaque utilisateur depuis votre annuaire ou votre fournisseur d’identité. Seule la photo est lue ; aucune donnée n’est renvoyée vers le service.',
} as const;

/** Modules de la vue d'ensemble. */
export const MODULE_HELP: Record<string, string> = {
  'Évaluation de configuration': 'Vérifie chaque machine contre les recommandations CIS (mots de passe, services inutiles, droits…) et signale les écarts.',
  'Intégrité des fichiers': 'Surveille les fichiers sensibles (configuration, binaires système) et alerte dès qu’ils sont modifiés, ajoutés ou supprimés.',
  'Détection de malware': 'Recherche des signes de logiciel malveillant : fichiers connus, rootkits, indicateurs de compromission (IOC).',
  'Threat hunting': 'Recherche libre dans tous les journaux pour retrouver la trace d’une attaque.',
  Vulnérabilités: 'Liste les failles connues par machine, avec leur gravité (CVSS), leur probabilité d’exploitation (EPSS) et leur exploitation réelle (KEV).',
  'MITRE ATT&CK': 'Classe les alertes selon la matrice MITRE ATT&CK, le référentiel mondial des techniques d’attaque, pour voir à quelle étape un attaquant en est.',
  'Scans & découverte': 'Lance et programme les analyses : vulnérabilités, découverte réseau, conformité, conteneurs.',
  Pentest: 'Test d’intrusion : attaque autorisée menée par une équipe qualifiée sur un périmètre signé. Sygnx en tient le registre et contrôle la configuration web, sans attaquer.',
  'Hardening & IaC': 'Détecte les mauvaises configurations dans vos fichiers Docker, Kubernetes et Terraform.',
  'Amazon Web Services': 'Récupère les journaux CloudTrail, les comptes IAM et les alertes Security Hub de vos comptes AWS.',
  'Microsoft Azure': 'Récupère les comptes Entra ID, les alertes Defender for Cloud et les journaux d’activité Azure.',
  'Active Directory': 'Synchronise utilisateurs, groupes et GPO, et repère les comptes à privilèges à risque.',
};

/** Outils du catalogue : à quoi ils servent concrètement. */
export const TOOL_HELP: Record<string, string> = {
  c2: 'Suricata analyse le trafic réseau en temps réel et repère les attaques connues (scans, exploits, communications avec des serveurs malveillants).',
  c3: 'Trivy analyse les images de conteneurs et les fichiers d’infrastructure pour trouver des failles connues, des secrets oubliés et des erreurs de configuration.',
  c4: 'Grafana affiche vos métriques dans des tableaux de bord personnalisables.',
  c5: 'Node Exporter collecte les métriques système (processeur, mémoire, disque, réseau) pour les rendre visibles dans Prometheus et Grafana.',
  c6: 'CrowdSec bloque automatiquement les adresses IP malveillantes, à partir de ce que la communauté observe sur des milliers de serveurs.',
  c7: 'Vault stocke les mots de passe, clés et certificats dans un coffre chiffré et les fait tourner automatiquement.',
  c8: 'Keycloak centralise la connexion à vos applications internes (SSO) avec double authentification.',
  c9: 'OpenVAS (Greenbone) scanne vos machines depuis le réseau pour trouver les failles connues et les services mal configurés.',
  c10: 'WireGuard crée un tunnel VPN chiffré pour administrer vos serveurs sans les exposer sur Internet.',
  c11: 'Veeam Agent sauvegarde postes et serveurs vers votre NAS, avec restauration fichier par fichier ou complète.',
  c12: 'Fail2ban bannit temporairement les adresses IP qui échouent trop souvent à se connecter (attaques par force brute).',
};
