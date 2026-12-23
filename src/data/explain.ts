// Explications « en clair » des règles de détection : ce qui s'est passé, ce que ça veut dire pour vous,
// quoi faire maintenant (avec la commande quand il y en a une) et comment vérifier.
// Rédigées pour un administrateur qui n'est pas spécialiste sécurité.

export interface Explain { what: string; impact: string; todo: string; command?: string; verify: string }

const BRUTE: Explain = {
  what: 'Une même adresse a essayé de nombreux mots de passe en peu de temps.',
  impact: 'Tant qu\'aucune connexion ne réussit, rien n\'est compromis ; mais un mot de passe faible finira par céder.',
  todo: 'Bloquez l\'adresse sur le pare-feu si elle est externe, et vérifiez que le compte visé a un mot de passe long et la MFA.',
  verify: 'Recherchez « source.ip:<adresse> » : plus aucun nouvel échec ne doit apparaître après le blocage.',
};

const HEAT: Explain = {
  what: 'La machine a dépassé un seuil de température (85 °C : alerte, 95 °C : critique).',
  impact: 'Au-delà, le processeur ralentit pour se protéger ; une chauffe durable abîme le matériel et peut provoquer des arrêts brutaux.',
  todo: 'Vérifiez la ventilation (poussière, ventilateur arrêté, salle trop chaude) et ce qui charge la machine (processus, tâche planifiée, minage).',
  command: 'sensors 2>/dev/null || cat /sys/class/hwmon/hwmon*/temp*_input',
  verify: 'La température affichée dans Agents & actifs doit redescendre sous 85 °C dans les minutes qui suivent.',
};

export const EXPLAIN: Record<string, Explain> = {
  'SX-1010': HEAT,
  'SX-1011': HEAT,
  'SX-5710': { ...BRUTE, what: 'Échec de connexion SSH (mauvais mot de passe ou compte inexistant).',
    todo: 'Si l\'adresse est externe : réservez SSH au VPN et imposez les clés.', command: "sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl reload ssh" },
  'SX-5715': { what: 'Connexion SSH réussie.', impact: 'Normal si la personne et l\'adresse sont connues.', todo: 'Vérifiez que le compte et l\'adresse sont attendus.', verify: 'Comparez avec les connexions habituelles du compte (recherche « user:<compte> »).' },
  'SX-5401': { what: 'Quelqu\'un a tenté d\'utiliser sudo sans en avoir le droit ou avec un mauvais mot de passe.', impact: 'Peut révéler un compte compromis qui cherche à devenir administrateur.', todo: 'Demandez à l\'utilisateur concerné s\'il est à l\'origine de la tentative.', verify: 'Plus aucun échec sudo pour ce compte.' },
  'SX-5902': { what: 'Un compte local a été créé sur un serveur Linux.', impact: 'Un attaquant crée souvent un compte pour revenir plus tard.', todo: 'Vérifiez que la création est prévue (ticket, intervention) ; sinon supprimez le compte.', command: 'userdel -r <compte>', verify: 'getent passwd <compte> ne renvoie plus rien.' },
  'SX-5903': { what: 'Un compte a été ajouté au groupe des administrateurs Linux (sudo / wheel).', impact: 'Ce compte peut désormais tout faire sur la machine.', todo: 'Confirmez que ce droit est voulu ; sinon retirez-le.', command: 'gpasswd -d <compte> sudo', verify: 'id <compte> ne mentionne plus sudo ni wheel.' },
  'SX-5501': { what: 'Des journaux système ou l\'historique des commandes ont été effacés.', impact: 'C\'est une technique classique pour effacer ses traces après une intrusion.', todo: 'Traitez comme un incident : identifiez le compte, sa session et ce qu\'il a fait avant.', verify: 'Les journaux sont de nouveau alimentés et le compte est sous contrôle.' },
  'SX-60122': { ...BRUTE, what: 'Échec de connexion Windows (événement 4625).' },
  'SX-60124': { what: 'Connexion Windows réussie (événement 4624).', impact: 'Normal en soi ; utile pour reconstituer une chronologie.', todo: 'Rien à faire, sauf si elle suit une série d\'échecs.', verify: '—' },
  'SX-60125': { what: 'Quelqu\'un s\'est connecté en Bureau à distance (RDP) depuis une adresse Internet.', impact: 'RDP exposé sur Internet est la première porte d\'entrée des rançongiciels.', todo: 'Fermez le port 3389 vers Internet et passez par un VPN avec MFA.', command: 'New-NetFirewallRule -DisplayName "Bloquer RDP Internet" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress Internet -Action Block', verify: 'Le diagnostic d\'exposition externe ne voit plus le port 3389.' },
  'SX-60115': { what: 'Un compte a été verrouillé après trop d\'échecs.', impact: 'Soit un oubli de mot de passe, soit une attaque en cours.', todo: 'Contactez l\'utilisateur avant de déverrouiller ; regardez d\'où viennent les échecs.', command: 'Unlock-ADAccount -Identity <compte>', verify: 'Le compte se connecte normalement et les échecs ont cessé.' },
  'SX-60109': { what: 'Un compte a été créé dans Windows ou l\'Active Directory.', impact: 'Un compte inconnu peut servir de porte dérobée.', todo: 'Vérifiez qu\'il correspond à une arrivée ou une demande.', verify: 'Le compte est connu et documenté.' },
  'SX-60110': { what: 'Le mot de passe d\'un compte a été réinitialisé par un autre compte.', impact: 'Normal pour le support ; suspect hors des heures ou pour un compte administrateur.', todo: 'Vérifiez qui a fait la réinitialisation et pourquoi.', verify: 'Le demandeur confirme l\'intervention.' },
  'SX-60154': { what: 'Un compte a été ajouté à un groupe d\'administrateurs (local ou du domaine).', impact: 'Ce compte obtient le contrôle des machines ou du domaine entier.', todo: 'Confirmez que l\'ajout est voulu ; sinon retirez immédiatement le compte du groupe.', command: 'Remove-ADGroupMember -Identity "<groupe>" -Members <compte> -Confirm:$false', verify: 'Get-ADGroupMember "<groupe>" ne liste plus le compte.' },
  'SX-60160': { what: 'Une tâche planifiée a été créée.', impact: 'Les attaquants s\'en servent pour se relancer automatiquement.', todo: 'Vérifiez le nom, le compte et la commande de la tâche.', command: 'Get-ScheduledTask | Sort-Object Date -Descending | Select-Object -First 5', verify: 'La tâche est connue, ou supprimée.' },
  'SX-60201': { what: 'Le journal de sécurité Windows a été effacé.', impact: 'Quasiment toujours malveillant : quelqu\'un efface ses traces.', todo: 'Traitez comme un incident : isolez la machine et identifiez le compte qui a effacé le journal.', verify: 'Le compte est identifié et ses mots de passe changés.' },
  'SX-60202': { what: 'Le journal système Windows a été effacé.', impact: 'Comme pour le journal de sécurité : effacement de traces.', todo: 'Identifiez le compte responsable et ce qu\'il a fait juste avant.', verify: 'L\'intervention est expliquée.' },
  'SX-60301': { what: 'Un nouveau service Windows a été installé.', impact: 'Normal lors d\'une installation de logiciel ; sinon, moyen classique de persistance.', todo: 'Vérifiez le nom et le chemin du programme installé.', command: 'Get-CimInstance Win32_Service | Sort-Object InstallDate -Descending | Select-Object -First 5 Name, PathName, StartName', verify: 'Le service correspond à un logiciel connu.' },
  'SX-61001': { what: 'Une commande a supprimé les sauvegardes ou clichés instantanés de Windows.', impact: 'C\'est ce que fait un rançongiciel juste avant de chiffrer : il empêche la restauration.', todo: 'URGENT : isolez immédiatement la machine du réseau, puis vérifiez vos sauvegardes hors ligne.', verify: 'La machine est isolée et vos sauvegardes hors ligne sont intactes.' },
  'SX-61002': { what: 'PowerShell a été lancé avec une commande encodée (illisible).', impact: 'Les logiciels malveillants cachent ainsi ce qu\'ils exécutent ; quelques outils légitimes le font aussi.', todo: 'Décodez la commande pour voir ce qu\'elle fait (base64 UTF-16).', command: '[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("<texte encodé>"))', verify: 'La commande décodée est connue et légitime.' },
  'SX-62123': { what: 'Microsoft Defender a détecté un logiciel malveillant.', impact: 'Defender l\'a généralement bloqué, mais la machine a été exposée.', todo: 'Lancez une analyse complète et cherchez d\'où vient le fichier.', command: 'Start-MpScan -ScanType FullScan', verify: 'L\'analyse complète ne trouve plus rien.' },
  'SX-62001': { what: 'La protection en temps réel de Microsoft Defender a été désactivée.', impact: 'La machine n\'est plus protégée ; les attaquants le font avant de déposer leur charge.', todo: 'Réactivez la protection et cherchez qui l\'a désactivée.', command: 'Set-MpPreference -DisableRealtimeMonitoring $false', verify: 'Get-MpComputerStatus indique RealTimeProtectionEnabled : True.' },
  'SX-COR-1001': { ...BRUTE, what: 'Au moins 10 échecs de connexion Windows en 5 minutes depuis la même adresse.' },
  'SX-COR-1002': { ...BRUTE, what: 'Au moins 10 échecs SSH en 5 minutes depuis la même adresse.' },
  'SX-COR-1003': { what: 'Une même adresse a essayé un mot de passe sur au moins 8 comptes différents.', impact: 'Attaque par pulvérisation : un mot de passe courant (Printemps2026!) sur tous les comptes.', todo: 'Bloquez l\'adresse, imposez la MFA et interdisez les mots de passe courants.', verify: 'Plus aucune tentative depuis cette adresse.' },
  'SX-COR-1004': { what: 'Une connexion a réussi juste après une série d\'échecs depuis la même adresse.', impact: 'Le mot de passe a probablement été deviné : le compte est à considérer comme compromis.', todo: 'URGENT : désactivez le compte, changez son mot de passe, fermez ses sessions, puis regardez ce qu\'il a fait.', command: 'Disable-ADAccount -Identity <compte>', verify: 'Le compte est désactivé ou son mot de passe changé, et aucune activité suspecte n\'a suivi.' },
  'SX-COR-1005': { what: 'Plusieurs comptes ont été verrouillés en peu de temps.', impact: 'Attaque en cours contre l\'annuaire, ou application mal configurée avec un ancien mot de passe.', todo: 'Trouvez la source des échecs (champ caller ou adresse IP).', verify: 'Les verrouillages ont cessé.' },
};

const BY_SOURCE: Record<string, string> = {
  suricata: 'Détection réseau de l\'IDS Suricata. Vérifiez si l\'action est « blocked » ; sinon, isolez la source et contrôlez la machine de destination.',
  fortigate: 'Journal du pare-feu FortiGate. Les champs src_ip, dst_ip et action indiquent qui parle à qui et si le flux a été autorisé.',
  defender: 'Événement Microsoft Defender sur un poste ou un serveur.',
  kernel: 'Message du noyau Linux : matériel, mémoire ou pilote.',
};

export function explainOf(rule: string, source: string): Explain | { text: string } | null {
  return EXPLAIN[rule] ?? (BY_SOURCE[source] ? { text: BY_SOURCE[source] } : null);
}
