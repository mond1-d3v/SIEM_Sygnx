// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Audit Active Directory (données de démonstration, domaine corp.local).
// Score de santé sur 100 inspiré des audits de type PingCastle : chaque anomalie retire des points.
// Les chemins d'attaque relient un point d'entrée réaliste aux « Admins du domaine » ; corriger une anomalie
// utilisée par une étape coupe le chemin.
import { useMemo } from 'react';
import type { Plan } from './remediation';
import { useActiveFixes } from './remediation';
import { DEMO } from './mock';
import { adState, useRemote, type AdFacts } from './remote';

export type AdCat = 'Comptes privilégiés' | 'Anomalies' | 'Objets périmés' | 'Délégations & ACL';
export interface AdIssue { id: string; cat: AdCat; sev: 'critical' | 'high' | 'medium' | 'low'; points: number; title: string; detail: string; fix: string; command: string; assets: string[]; plan: Plan }

export const AD_ISSUES: AdIssue[] = [
  { id: 'a1', cat: 'Comptes privilégiés', sev: 'critical', points: 10, title: 'Compte de service kerberoastable membre des Admins du domaine',
    detail: 'svc_sql porte un SPN (MSSQLSvc/srv-sql-01) et son mot de passe date de 2019 : tout utilisateur du domaine peut demander un ticket et le casser hors ligne.',
    fix: 'Retirer svc_sql des Admins du domaine et le convertir en gMSA', command: 'Remove-ADGroupMember "Domain Admins" svc_sql; New-ADServiceAccount svc_sql_gmsa ...', assets: ['dc-ad-01'],
    plan: { steps: ['Inventorier les usages de svc_sql (journaux 4624 sur 30 jours)', 'Créer le gMSA svc_sql_gmsa et autoriser srv-sql-01', 'Basculer le service SQL sur le gMSA', 'Retirer svc_sql du groupe Admins du domaine'],
      changes: [{ target: 'Groupe « Admins du domaine »', before: '9 membres dont svc_sql', after: '8 membres' }, { target: 'Service MSSQLSERVER · srv-sql-01', before: 'CORP\\svc_sql (mot de passe 2019)', after: 'CORP\\svc_sql_gmsa$ (rotation automatique)' }],
      restart: ['Service SQL Server (srv-sql-01)'], downtime: '≈ 30 s pendant le redémarrage SQL', risk: 'modéré', rollback: 'Réintégration de svc_sql au groupe et retour du service sur l\'ancien compte' } },
  { id: 'a5', cat: 'Anomalies', sev: 'critical', points: 8, title: 'Mot de passe administrateur local identique sur 34 postes',
    detail: 'Aucune solution LAPS : compromettre un poste donne l\'accès administrateur à tous les autres (mouvement latéral).',
    fix: 'Déployer Windows LAPS par GPO', command: 'Update-LapsADSchema; Set-LapsADComputerSelfPermission -Identity "OU=Postes,DC=corp,DC=local"', assets: ['dc-ad-01'],
    plan: { steps: ['Étendre le schéma pour Windows LAPS', 'Donner aux postes le droit d\'écrire leur mot de passe', 'Créer la GPO « LAPS — postes » (rotation 30 jours, 20 caractères)', 'Lier la GPO à l\'OU Postes'],
      changes: [{ target: 'OU=Postes · GPO', before: '(aucune)', after: 'LAPS — postes (BackupDirectory=AD, PasswordAgeDays=30)' }, { target: '34 postes · compte Administrateur local', before: 'mot de passe commun', after: 'mot de passe unique, renouvelé tous les 30 jours' }],
      restart: [], downtime: 'Aucune (application au prochain rafraîchissement GPO)', risk: 'faible', rollback: 'Délier la GPO LAPS ; les mots de passe en place restent valides' } },
  { id: 'a6', cat: 'Délégations & ACL', sev: 'critical', points: 8, title: 'Le groupe Helpdesk a le contrôle total sur « Admins du domaine »',
    detail: 'ACL GenericAll héritée d\'une ancienne délégation : n\'importe quel technicien du support peut s\'ajouter aux Admins du domaine.',
    fix: 'Supprimer l\'ACE GenericAll du groupe Helpdesk', command: 'dsacls "CN=Domain Admins,CN=Users,DC=corp,DC=local" /R CORP\\Helpdesk', assets: ['dc-ad-01'],
    plan: { steps: ['Exporter l\'ACL actuelle du groupe', 'Retirer l\'entrée GenericAll de CORP\\Helpdesk', 'Vérifier qu\'AdminSDHolder ne la réapplique pas'],
      changes: [{ target: 'CN=Domain Admins · ACL', before: 'CORP\\Helpdesk : GenericAll', after: '(entrée supprimée)' }], restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Réimport de l\'ACL exportée à l\'étape 1' } },
  { id: 'a2', cat: 'Comptes privilégiés', sev: 'high', points: 5, title: '3 comptes sans pré-authentification Kerberos (AS-REP roasting)',
    detail: 'e.lambert, test01 et scanner_old ont l\'option « ne pas exiger la pré-authentification » : leur empreinte de mot de passe s\'obtient sans identifiant.',
    fix: 'Réactiver la pré-authentification Kerberos', command: 'Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} | Set-ADAccountControl -DoesNotRequirePreAuth $false', assets: ['dc-ad-01'],
    plan: { steps: ['Lister les comptes concernés', 'Réactiver la pré-authentification', 'Forcer le changement de mot de passe de e.lambert'],
      changes: [{ target: 'e.lambert, test01, scanner_old · userAccountControl', before: 'DONT_REQ_PREAUTH', after: '(pré-authentification exigée)' }], restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Remise de l\'option sur les 3 comptes' } },
  { id: 'a3', cat: 'Anomalies', sev: 'high', points: 5, title: 'Mot de passe du compte krbtgt inchangé depuis 1 412 jours',
    detail: 'Un attaquant qui a obtenu cette clé un jour peut forger des tickets « golden ticket » tant qu\'elle n\'est pas renouvelée.',
    fix: 'Renouveler deux fois la clé krbtgt (à 24 h d\'intervalle)', command: 'New-KrbtgtKeys.ps1 -Mode Reset -Domain corp.local', assets: ['dc-ad-01'],
    plan: { steps: ['Contrôler la réplication entre contrôleurs de domaine', 'Premier renouvellement de la clé krbtgt', 'Attendre la durée de vie maximale des tickets (10 h)', 'Second renouvellement'],
      changes: [{ target: 'CN=krbtgt · pwdLastSet', before: '2023-01-31', after: 'aujourd\'hui (deux fois)' }], restart: [], downtime: 'Aucune (quelques reconnexions possibles)', risk: 'modéré', rollback: 'Pas de retour à l\'ancienne clé (volontaire) : les tickets en cours restent valides jusqu\'à expiration' } },
  { id: 'a4', cat: 'Délégations & ACL', sev: 'high', points: 5, title: 'Délégation Kerberos non contrainte sur SRV-FICHIERS',
    detail: 'Tout compte qui s\'y authentifie y laisse un ticket réutilisable, y compris un contrôleur de domaine forcé à se connecter (coercition).',
    fix: 'Passer en délégation contrainte (cifs vers srv-sql-01 uniquement)', command: 'Set-ADComputer SRV-FICHIERS -TrustedForDelegation $false -Add @{"msDS-AllowedToDelegateTo"="cifs/srv-sql-01"}', assets: ['dc-ad-01'],
    plan: { steps: ['Relever les délégations utilisées (journaux 4769)', 'Désactiver la délégation non contrainte', 'Déclarer la délégation contrainte nécessaire'],
      changes: [{ target: 'SRV-FICHIERS · délégation', before: 'TRUSTED_FOR_DELEGATION (non contrainte)', after: 'contrainte : cifs/srv-sql-01' }], restart: [], downtime: 'Aucune', risk: 'modéré', rollback: 'Réactivation de TrustedForDelegation' } },
  { id: 'a11', cat: 'Anomalies', sev: 'high', points: 4, title: 'Mot de passe en clair dans les préférences de stratégie de groupe (SYSVOL)',
    detail: 'Groups.xml contient un cpassword pour svc_deploy, déchiffrable par tout utilisateur (la clé AES est publique).',
    fix: 'Supprimer la préférence et changer le mot de passe de svc_deploy', command: 'Remove-Item \\\\corp.local\\SYSVOL\\...\\Groups.xml; Set-ADAccountPassword svc_deploy -Reset', assets: ['dc-ad-01'],
    plan: { steps: ['Sauvegarder la GPO concernée', 'Supprimer Groups.xml', 'Générer un nouveau mot de passe pour svc_deploy'],
      changes: [{ target: 'SYSVOL · {31B2F340…}\\Machine\\Preferences\\Groups\\Groups.xml', before: 'cpassword="j1Uyj3Vx8TY9…"', after: '(fichier supprimé)' }], restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Restauration de la GPO sauvegardée (le mot de passe reste changé)' } },
  { id: 'a9', cat: 'Anomalies', sev: 'high', points: 4, title: 'NTLMv1 encore accepté par les contrôleurs de domaine',
    detail: 'LmCompatibilityLevel = 3 : les réponses NTLMv1 se cassent en quelques heures.',
    fix: 'N\'accepter que NTLMv2 (niveau 5)', command: 'Set-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa LmCompatibilityLevel 5', assets: ['dc-ad-01'],
    plan: { steps: ['Vérifier l\'absence de clients NTLMv1 (journal 4624, 30 jours)', 'Passer LmCompatibilityLevel à 5 par GPO'],
      changes: [{ target: 'dc-ad-01 · LmCompatibilityLevel', before: '3', after: '5' }], restart: [], downtime: 'Aucune', risk: 'modéré', rollback: 'Remise de la valeur 3 par GPO' } },
  { id: 'a7', cat: 'Comptes privilégiés', sev: 'medium', points: 3, title: '9 membres dans « Admins du domaine »',
    detail: 'Recommandation : 5 au maximum, avec des comptes d\'administration dédiés et non utilisés pour la messagerie.',
    fix: 'Retirer les 4 comptes nominatifs utilisés au quotidien', command: 'Remove-ADGroupMember "Domain Admins" n.garnier,c.rousseau,admin_old,test_adm', assets: ['dc-ad-01'],
    plan: { steps: ['Créer des comptes d\'administration dédiés si nécessaire', 'Retirer les 4 comptes du groupe'], changes: [{ target: 'Groupe « Admins du domaine »', before: '9 membres', after: '5 membres' }], restart: [], downtime: 'Aucune', risk: 'modéré', rollback: 'Réintégration des 4 comptes' } },
  { id: 'a8', cat: 'Objets périmés', sev: 'medium', points: 3, title: '27 comptes inactifs depuis plus de 180 jours encore actifs',
    detail: 'Dont 4 anciens prestataires. Ce sont des comptes que personne ne surveille.',
    fix: 'Désactiver les comptes et les déplacer dans l\'OU Désactivés', command: 'Search-ADAccount -AccountInactive -TimeSpan 180 -UsersOnly | Disable-ADAccount', assets: ['dc-ad-01'],
    plan: { steps: ['Exporter la liste des 27 comptes', 'Désactiver les comptes', 'Les déplacer dans OU=Désactivés'], changes: [{ target: '27 comptes utilisateurs', before: 'activés', after: 'désactivés (supprimables après 90 jours)' }], restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Réactivation depuis la liste exportée' } },
  { id: 'a10', cat: 'Anomalies', sev: 'medium', points: 2, title: 'Service Spouleur d\'impression actif sur le contrôleur de domaine',
    detail: 'Permet de forcer le contrôleur à s\'authentifier ailleurs (coercition), combiné à la délégation non contrainte.',
    fix: 'Arrêter et désactiver le spouleur sur les contrôleurs', command: 'Stop-Service Spooler; Set-Service Spooler -StartupType Disabled', assets: ['dc-ad-01'],
    plan: { steps: ['Vérifier qu\'aucune imprimante n\'est partagée par le contrôleur', 'Arrêter et désactiver le service'], changes: [{ target: 'dc-ad-01 · service Spooler', before: 'Automatique, démarré', after: 'Désactivé, arrêté' }], restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Set-Service Spooler -StartupType Automatic; Start-Service Spooler' } },
  { id: 'a12', cat: 'Objets périmés', sev: 'low', points: 1, title: '12 comptes avec un mot de passe qui n\'expire jamais',
    detail: 'Comptes utilisateurs nominatifs (hors comptes de service).', fix: 'Retirer l\'option et appliquer la politique de mots de passe', command: 'Get-ADUser -Filter {PasswordNeverExpires -eq $true} | Set-ADUser -PasswordNeverExpires $false', assets: ['dc-ad-01'],
    plan: { steps: ['Lister les comptes', 'Retirer l\'option PasswordNeverExpires'], changes: [{ target: '12 comptes', before: 'PasswordNeverExpires', after: '(politique du domaine)' }], restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Remise de l\'option sur les 12 comptes' } },
];

export interface PathStep { from: string; to: string; how: string; issue?: string }
export interface AttackPath { id: string; name: string; entry: string; steps: PathStep[] }
export const AD_PATHS: AttackPath[] = [
  { id: 'p1', name: 'Hameçonnage → Kerberoasting', entry: 'Utilisateur du domaine (poste hameçonné)', steps: [
    { from: 'l.moreau', to: 'svc_sql', how: 'Kerberoasting : ticket demandé puis cassé hors ligne', issue: 'a1' },
    { from: 'svc_sql', to: 'Admins du domaine', how: 'Membre direct du groupe', issue: 'a1' }] },
  { id: 'p2', name: 'Mouvement latéral par mot de passe local', entry: 'Poste pc-compta-07 compromis', steps: [
    { from: 'pc-compta-07', to: '34 postes', how: 'Même mot de passe administrateur local partout', issue: 'a5' },
    { from: '34 postes', to: 'helpdesk_adm', how: 'Session du support récupérée en mémoire' },
    { from: 'helpdesk_adm', to: 'Admins du domaine', how: 'GenericAll sur le groupe : s\'y ajoute', issue: 'a6' }] },
  { id: 'p3', name: 'SYSVOL → délégation non contrainte', entry: 'N\'importe quel utilisateur authentifié', steps: [
    { from: 'Utilisateur', to: 'svc_deploy', how: 'Mot de passe lu dans Groups.xml (SYSVOL)', issue: 'a11' },
    { from: 'svc_deploy', to: 'SRV-FICHIERS', how: 'Administrateur local du serveur' },
    { from: 'SRV-FICHIERS', to: 'DC-AD-01$', how: 'Coercition du DC (spouleur) + délégation non contrainte', issue: 'a4' },
    { from: 'DC-AD-01$', to: 'Admins du domaine', how: 'DCSync : extraction de toutes les empreintes' }] },
];

export const AD_CATS: AdCat[] = ['Comptes privilégiés', 'Anomalies', 'Délégations & ACL', 'Objets périmés'];
export const AD_MAX = 100;

/* ------------------------------------------------------------------ Espace réel : anomalies calculées à partir des faits collectés */
const list = (a: string[], more = 0) => a.join(', ') + (more > a.length ? ` (+${more - a.length})` : '');
const plan = (steps: string[], target: string, before: string, after: string, risk: Plan['risk'], rollback: string, restart: string[] = []): Plan =>
  ({ steps, changes: [{ target, before, after }], restart, downtime: restart.length ? 'Courte, au redémarrage du service' : 'Aucune', risk, rollback });

export function issuesFrom(f: AdFacts): AdIssue[] {
  const dc = f.host, dom = f.domain ?? 'domaine', out: AdIssue[] = [];
  const dn = dom.split('.').map(p => `DC=${p}`).join(',');
  if (f.kerberoastableAdmins.length) out.push({ id: 'a1', cat: 'Comptes privilégiés', sev: 'critical', points: 10, title: `${f.kerberoastableAdmins.length} compte(s) à privilèges kerberoastable(s)`,
    detail: `${list(f.kerberoastableAdmins)} porte(nt) un SPN et appartien(nen)t à un groupe protégé (adminCount=1) : tout utilisateur du domaine peut demander un ticket et casser le mot de passe hors ligne.`,
    fix: 'Retirer les SPN des comptes à privilèges ou les remplacer par des gMSA', command: `Get-ADUser -Filter {ServicePrincipalName -like "*" -and AdminCount -eq 1} -Properties ServicePrincipalName | Select SamAccountName, ServicePrincipalName`, assets: [dc],
    plan: plan(['Identifier les services qui utilisent ces comptes', 'Créer un gMSA par service', 'Basculer les services', 'Retirer les comptes des groupes privilégiés'], 'Comptes de service privilégiés', list(f.kerberoastableAdmins), 'gMSA (rotation automatique) sans privilège de domaine', 'modéré', 'Retour des services sur les anciens comptes') });
  if (f.laps === false) out.push({ id: 'a5', cat: 'Anomalies', sev: 'critical', points: 8, title: 'LAPS non déployé : mot de passe administrateur local non géré',
    detail: 'Aucun attribut LAPS dans le schéma : le mot de passe administrateur local est probablement identique sur de nombreux postes (mouvement latéral).',
    fix: 'Déployer Windows LAPS par GPO', command: `Update-LapsADSchema; Set-LapsADComputerSelfPermission -Identity "OU=Postes,${dn}"`, assets: [dc],
    plan: plan(['Étendre le schéma pour Windows LAPS', 'Donner aux postes le droit d’écrire leur mot de passe', 'Créer et lier la GPO LAPS (rotation 30 jours)'], 'Postes · compte Administrateur local', 'mot de passe non géré', 'mot de passe unique, renouvelé tous les 30 jours', 'faible', 'Délier la GPO LAPS') });
  if (f.asrep.length) out.push({ id: 'a2', cat: 'Comptes privilégiés', sev: 'high', points: 5, title: `${f.asrep.length} compte(s) sans pré-authentification Kerberos (AS-REP roasting)`,
    detail: `${list(f.asrep)} : leur empreinte de mot de passe s’obtient sans identifiant.`, fix: 'Réactiver la pré-authentification Kerberos',
    command: 'Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} | Set-ADAccountControl -DoesNotRequirePreAuth $false', assets: [dc],
    plan: plan(['Lister les comptes concernés', 'Réactiver la pré-authentification', 'Changer leurs mots de passe'], 'userAccountControl', 'DONT_REQ_PREAUTH', '(pré-authentification exigée)', 'faible', 'Remise de l’option sur les comptes') });
  if ((f.krbtgtAgeDays ?? 0) > 180) out.push({ id: 'a3', cat: 'Anomalies', sev: 'high', points: 5, title: `Mot de passe du compte krbtgt inchangé depuis ${f.krbtgtAgeDays} jours`,
    detail: 'Un attaquant qui a obtenu cette clé peut forger des « golden tickets » tant qu’elle n’est pas renouvelée (recommandation : tous les 180 jours).',
    fix: 'Renouveler deux fois la clé krbtgt (à 24 h d’intervalle)', command: `New-KrbtgtKeys.ps1 -Mode Reset -Domain ${dom}`, assets: [dc],
    plan: plan(['Contrôler la réplication entre contrôleurs', 'Premier renouvellement', 'Attendre 10 h (durée de vie des tickets)', 'Second renouvellement'], 'CN=krbtgt · pwdLastSet', `il y a ${f.krbtgtAgeDays} jours`, 'aujourd’hui (deux fois)', 'modéré', 'Pas de retour arrière (volontaire)') });
  if (f.unconstrained.length) out.push({ id: 'a4', cat: 'Délégations & ACL', sev: 'high', points: 5, title: `Délégation Kerberos non contrainte sur ${list(f.unconstrained.slice(0, 3), f.unconstrained.length)}`,
    detail: 'Tout compte qui s’y authentifie y laisse un ticket réutilisable, y compris un contrôleur de domaine forcé à se connecter (coercition).',
    fix: 'Passer en délégation contrainte', command: f.unconstrained.map(c => `Set-ADComputer ${c} -TrustedForDelegation $false`).join('; '), assets: [dc],
    plan: plan(['Relever les délégations utilisées (journal 4769)', 'Désactiver la délégation non contrainte', 'Déclarer les délégations contraintes nécessaires'], 'Délégation', 'non contrainte', 'contrainte (services précis)', 'modéré', 'Set-ADComputer <nom> -TrustedForDelegation $true') });
  if (f.gppPasswords.length) out.push({ id: 'a11', cat: 'Anomalies', sev: 'high', points: 4, title: 'Mot de passe en clair dans les préférences de stratégie de groupe (SYSVOL)',
    detail: `${list(f.gppPasswords.slice(0, 3), f.gppPasswords.length)} contien(nen)t un cpassword déchiffrable par tout utilisateur (la clé AES est publique).`,
    fix: 'Supprimer ces préférences et changer les mots de passe concernés', command: `Get-ChildItem "$env:SystemRoot\\SYSVOL\\domain\\Policies" -Recurse -Include *.xml | Select-String 'cpassword="[^"]+' -List`, assets: [dc],
    plan: plan(['Sauvegarder les GPO concernées', 'Supprimer les préférences contenant un cpassword', 'Changer les mots de passe exposés'], 'SYSVOL', 'cpassword présent', '(préférences supprimées)', 'faible', 'Restauration des GPO sauvegardées') });
  if (f.lmCompat !== null && f.lmCompat < 5) out.push({ id: 'a9', cat: 'Anomalies', sev: 'high', points: 4, title: `NTLMv1 encore accepté (LmCompatibilityLevel = ${f.lmCompat})`,
    detail: 'Les réponses NTLMv1 se cassent en quelques heures.', fix: 'N’accepter que NTLMv2 (niveau 5)',
    command: 'Set-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa LmCompatibilityLevel 5', assets: [dc],
    plan: plan(['Vérifier l’absence de clients NTLMv1 (journal 4624)', 'Passer LmCompatibilityLevel à 5 par GPO'], `${dc} · LmCompatibilityLevel`, String(f.lmCompat), '5', 'modéré', 'Remise de l’ancienne valeur par GPO') });
  if ((f.domainAdminsCount ?? 0) > 5) out.push({ id: 'a7', cat: 'Comptes privilégiés', sev: 'medium', points: 3, title: `${f.domainAdminsCount} membres dans « Admins du domaine »`,
    detail: `Recommandation : 5 au maximum, avec des comptes d’administration dédiés. Membres : ${list(f.domainAdmins.slice(0, 8), f.domainAdminsCount ?? 0)}.`,
    fix: 'Réduire le groupe aux comptes d’administration dédiés', command: 'Get-ADGroupMember "Domain Admins" -Recursive | Select SamAccountName', assets: [dc],
    plan: plan(['Créer des comptes d’administration dédiés si nécessaire', 'Retirer les comptes utilisés au quotidien'], 'Groupe « Admins du domaine »', `${f.domainAdminsCount} membres`, '5 membres au plus', 'modéré', 'Réintégration des comptes retirés') });
  if ((f.inactive180 ?? 0) > 0) out.push({ id: 'a8', cat: 'Objets périmés', sev: 'medium', points: 3, title: `${f.inactive180} compte(s) inactif(s) depuis plus de 180 jours encore actif(s)`,
    detail: 'Des comptes que personne ne surveille : cible idéale pour un attaquant.', fix: 'Désactiver les comptes et les déplacer dans une OU dédiée',
    command: 'Search-ADAccount -AccountInactive -TimeSpan 180 -UsersOnly | Where-Object Enabled | Disable-ADAccount', assets: [dc],
    plan: plan(['Exporter la liste des comptes', 'Les désactiver', 'Les déplacer dans OU=Désactivés'], `${f.inactive180} comptes utilisateurs`, 'activés', 'désactivés', 'faible', 'Réactivation des comptes exportés') });
  if (f.spoolerOnDc) out.push({ id: 'a10', cat: 'Anomalies', sev: 'medium', points: 2, title: 'Service Spouleur d’impression actif sur le contrôleur de domaine',
    detail: 'Permet de forcer le contrôleur à s’authentifier ailleurs (coercition).', fix: 'Arrêter et désactiver le spouleur sur les contrôleurs',
    command: 'Stop-Service Spooler; Set-Service Spooler -StartupType Disabled', assets: [dc],
    plan: plan(['Vérifier qu’aucune imprimante n’est partagée par le contrôleur', 'Arrêter et désactiver le service'], `${dc} · Spooler`, 'démarré', 'désactivé', 'faible', 'Set-Service Spooler -StartupType Automatic; Start-Service Spooler') });
  if ((f.neverExpires ?? 0) > 0) out.push({ id: 'a12', cat: 'Objets périmés', sev: 'low', points: 1, title: `${f.neverExpires} compte(s) avec un mot de passe qui n’expire jamais`,
    detail: 'Comptes utilisateurs nominatifs (hors comptes de service).', fix: 'Retirer l’option et appliquer la politique de mots de passe',
    command: 'Get-ADUser -Filter {PasswordNeverExpires -eq $true -and Enabled -eq $true} | Set-ADUser -PasswordNeverExpires $false', assets: [dc],
    plan: plan(['Lister les comptes', 'Retirer l’option PasswordNeverExpires'], `${f.neverExpires} comptes`, 'PasswordNeverExpires', '(politique du domaine)', 'faible', 'Remise de l’option') });
  return out;
}

export function pathsFrom(f: AdFacts, issues: AdIssue[]): AttackPath[] {
  const has = (id: string) => issues.some(i => i.id === id), out: AttackPath[] = [];
  if (has('a1')) out.push({ id: 'p1', name: 'Kerberoasting d’un compte à privilèges', entry: 'Utilisateur du domaine (poste hameçonné)', steps: [
    { from: 'Utilisateur', to: f.kerberoastableAdmins[0], how: 'Ticket de service demandé puis cassé hors ligne', issue: 'a1' },
    { from: f.kerberoastableAdmins[0], to: 'Admins du domaine', how: 'Compte protégé (adminCount=1)', issue: 'a1' }] });
  if (has('a5')) out.push({ id: 'p2', name: 'Mouvement latéral par mot de passe local', entry: 'Un poste compromis', steps: [
    { from: 'Poste compromis', to: 'Autres postes', how: 'Même mot de passe administrateur local (pas de LAPS)', issue: 'a5' },
    { from: 'Autres postes', to: 'Admins du domaine', how: 'Session d’un administrateur récupérée en mémoire' }] });
  if (has('a11')) out.push({ id: 'p3', name: 'Mot de passe lu dans SYSVOL', entry: 'N’importe quel utilisateur authentifié', steps: [
    { from: 'Utilisateur', to: 'Compte de la préférence GPO', how: 'cpassword déchiffré', issue: 'a11' },
    ...(has('a4') ? [{ from: 'Compte de la préférence GPO', to: f.unconstrained[0], how: 'Accès au serveur à délégation non contrainte' }, { from: f.unconstrained[0], to: 'Admins du domaine', how: 'Coercition du DC + délégation non contrainte', issue: 'a4' }] : [])] });
  if (has('a2')) out.push({ id: 'p4', name: 'AS-REP roasting', entry: 'Accès au réseau interne, sans compte', steps: [
    { from: 'Attaquant', to: f.asrep[0], how: 'Empreinte obtenue sans pré-authentification', issue: 'a2' }] });
  return out;
}

export function useAd() {
  const active = useActiveFixes();
  const remote = useRemote();
  return useMemo(() => {
    const facts = DEMO ? null : adState.facts;
    const all = DEMO ? AD_ISSUES : facts && !facts.error ? issuesFrom(facts) : [];
    const open = all.filter(i => !active.has('ad:' + i.id));
    const fixed = new Set(all.filter(i => active.has('ad:' + i.id)).map(i => i.id));
    const score = AD_MAX - open.reduce((a, i) => a + i.points, 0);
    const paths = (DEMO ? AD_PATHS : facts ? pathsFrom(facts, all) : []).map(p => ({ ...p, cut: p.steps.some(s => s.issue && fixed.has(s.issue)) }));
    return { all, open, fixed, score, paths, facts };
  }, [active, remote]); // eslint-disable-line react-hooks/exhaustive-deps
}
