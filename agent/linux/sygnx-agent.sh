#!/usr/bin/env bash
# SYGNX_AGENT_SCRIPT — Agent Sygnx pour Linux (Debian, Ubuntu, RHEL, Rocky, Alma, Fedora, Proxmox…)
#
# Installation (root) :
#   curl -fsSL https://<console>/agent/install.sh | sudo SYGNX_URL=https://<console> SYGNX_TOKEN=sgx_… bash -s -- install
# ou, avec le fichier préconfiguré téléchargé depuis la console :
#   sudo bash sygnx-agent-<nom>.sh install
#
# Commandes : install | uninstall | status | once (une remontée, sortie détaillée) | collect (affiche le JSON sans l'envoyer) | run (service)
#             pkg (root, lancé par systemd : installation d'un outil de la liste blanche demandée depuis le catalogue)
#
# Sécurité :
#  - l'agent tourne sous un compte système dédié « sygnx », sans droits root (groupes systemd-journal et adm pour lire les journaux) ;
#  - le secret de l'agent est stocké dans /etc/sygnx/auth.hdr (0640 root:sygnx), jamais dans la ligne de commande ;
#  - HTTPS obligatoire (TLS ≥ 1.2, certificat vérifié) ; SYGNX_CA_FILE pour une autorité interne ;
#  - le serveur ne peut demander que des actions d'une liste blanche (aucune commande arbitraire) ;
#  - les installations du catalogue passent par un service root séparé (sygnx-pkg) qui n'accepte que des paquets
#    officiels de la distribution, d'une liste figée dans ce script : l'agent lui-même reste sans privilège.
set -u
umask 077

AGENT_VERSION="1.4.1"
SYGNX_URL="${SYGNX_URL:-__SYGNX_URL__}"
SYGNX_TOKEN="${SYGNX_TOKEN:-__SYGNX_TOKEN__}"
SYGNX_ALLOW_HTTP="${SYGNX_ALLOW_HTTP:-__SYGNX_ALLOW_HTTP__}"
case "$SYGNX_URL" in __*) SYGNX_URL="" ;; esac
case "$SYGNX_TOKEN" in __*) SYGNX_TOKEN="" ;; esac
case "$SYGNX_ALLOW_HTTP" in 1) ;; *) SYGNX_ALLOW_HTTP=0 ;; esac

ETC=/etc/sygnx
STATE=/var/lib/sygnx
BIN=/usr/local/bin/sygnx-agent
UNIT=/etc/systemd/system/sygnx-agent.service
SVC_USER=sygnx

log() { printf '%s sygnx-agent: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }
die() { log "ERREUR : $*"; exit 1; }

# Explique un refus d'enrôlement à partir du code HTTP et du code d'erreur renvoyé par le serveur.
enroll_error() {
  local code="$1" err; err=$(printf '%s' "$2" | sed -n 's/.*"error":"\([a-z_]*\)".*/\1/p')
  case "$err" in
    https_obligatoire) printf '%s' "enrôlement refusé (HTTP $code, https_obligatoire) : le serveur n'accepte pas d'agent en HTTP. Utilisez l'adresse HTTPS de la console ; pour un test isolé seulement, mettez SYGNX_ALLOW_HTTP_AGENTS=1 dans le .env du serveur puis « docker compose up -d »." ;;
    jeton_invalide) printf '%s' "enrôlement refusé (HTTP $code, jeton_invalide) : jeton inconnu, expiré, révoqué ou déjà utilisé le nombre de fois prévu. Générez-en un nouveau dans « Déployer un agent »." ;;
    trop_de_tentatives) printf '%s' "enrôlement refusé (HTTP $code) : trop de tentatives, réessayez dans une minute." ;;
    *) if [ "$code" = 000 ]; then printf '%s' "serveur injoignable à $SYGNX_URL (adresse, port, pare-feu ou certificat ?)."
       else printf '%s' "enrôlement refusé (HTTP $code${err:+, $err})."; fi ;;
  esac
}

# ---------------------------------------------------------------- Utilitaires
json_str() { # chaîne → littéral JSON
  printf '"%s"' "$(printf '%s' "${1:-}" | tr -d '\000-\010\013\014\016-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/ /g' | tr '\n\r' '  ')"
}
num() { case "${1:-}" in ''|*[!0-9.]*) printf 'null' ;; *) printf '%s' "$1" ;; esac; }
have() { command -v "$1" >/dev/null 2>&1; }

check_url() {
  case "$SYGNX_URL" in
    https://*) ;;
    http://*) [ "${SYGNX_ALLOW_HTTP:-0}" = 1 ] || die "URL en HTTP refusée (HTTPS obligatoire). Pour un test local uniquement : SYGNX_ALLOW_HTTP=1." ;;
    *) die "SYGNX_URL invalide : « $SYGNX_URL »" ;;
  esac
}
CURL_OPTS=()
set_curl_opts() {
  check_url
  CURL_OPTS=(-sS --max-time 30 --connect-timeout 10 --retry 2 --retry-delay 3)
  case "$SYGNX_URL" in https://*) CURL_OPTS+=(--proto '=https' --tlsv1.2) ;; esac
  if [ -n "${SYGNX_CA_FILE:-}" ]; then CURL_OPTS+=(--cacert "$SYGNX_CA_FILE"); fi
}

# ---------------------------------------------------------------- Collecte
read_cpu() { awk '/^cpu /{idle=$5+$6; total=0; for(i=2;i<=NF;i++) total+=$i; print idle, total}' /proc/stat; }
read_net() { awk 'NR>2{gsub(":"," "); if($1!="lo"){rx+=$2; tx+=$10}} END{print rx+0, tx+0}' /proc/net/dev; }

# Température du processeur (°C) : capteurs matériels hwmon (coretemp Intel, k10temp/zenpower AMD, SoC ARM, ACPI),
# sinon zones thermiques du noyau. Vide si la machine n'expose aucun capteur (VM, conteneur, WSL).
read_temp() {
  local best=0 d n f v
  for d in /sys/class/hwmon/hwmon*; do
    n=$(cat "$d/name" 2>/dev/null) || continue
    case "$n" in coretemp|k10temp|zenpower|cpu_thermal|soc_thermal|acpitz|thinkpad|dell_smm) ;; *) continue ;; esac
    for f in "$d"/temp*_input; do
      v=$(cat "$f" 2>/dev/null) || continue
      case "$v" in ''|*[!0-9]*) continue ;; esac
      [ "$v" -gt "$best" ] && best=$v
    done
  done
  if [ "$best" -eq 0 ]; then
    for f in /sys/class/thermal/thermal_zone*/temp; do
      v=$(cat "$f" 2>/dev/null) || continue
      case "$v" in ''|*[!0-9]*) continue ;; esac
      [ "$v" -gt "$best" ] && best=$v
    done
  fi
  # Millidegrés → degrés ; hors 1–149 °C : capteur absent ou valeur aberrante.
  [ "$best" -gt 1000 ] && [ "$best" -lt 150000 ] && printf '%d' $((best / 1000))
  return 0
}

PREV_CPU="" PREV_NET="" PREV_T=""
metrics_json() {
  local cpu_now net_now t cpu=null netin=null netout=null
  cpu_now=$(read_cpu); net_now=$(read_net); t=$(date +%s)
  if [ -z "$PREV_CPU" ]; then sleep 1; PREV_CPU=$cpu_now; PREV_NET=$net_now; PREV_T=$((t - 1)); cpu_now=$(read_cpu); net_now=$(read_net); t=$(date +%s); fi
  cpu=$(echo "$PREV_CPU $cpu_now" | awk '{di=$3-$1; dt=$4-$2; if(dt>0) printf "%.1f", (1-di/dt)*100; else print "null"}')
  local dt=$((t - PREV_T)); [ "$dt" -le 0 ] && dt=1
  netin=$(echo "$PREV_NET $net_now $dt" | awk '{v=($3-$1)/1024/$5; if(v<0)v=0; printf "%.1f", v}')
  netout=$(echo "$PREV_NET $net_now $dt" | awk '{v=($4-$2)/1024/$5; if(v<0)v=0; printf "%.1f", v}')
  PREV_CPU=$cpu_now; PREV_NET=$net_now; PREV_T=$t
  local ram disk temp
  ram=$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{if(t>0) printf "%.1f", (1-a/t)*100; else print "null"}' /proc/meminfo)
  disk=$(df -P / 2>/dev/null | awk 'NR==2{gsub("%","",$5); print $5}')
  temp=$(read_temp)
  printf '{"cpu":%s,"ram":%s,"disk":%s,"netIn":%s,"netOut":%s,"temp":%s}' "$(num "$cpu")" "$(num "$ram")" "$(num "$disk")" "$(num "$netin")" "$(num "$netout")" "$(num "$temp")"
}

os_field() { ( . /etc/os-release 2>/dev/null; eval "printf '%s' \"\${$1:-}\"" ); }

host_json() {
  local kind=server ip gpu=""
  if [ -d /etc/pve ]; then kind=hypervisor
  elif have systemd-detect-virt; then
    if systemd-detect-virt -cq 2>/dev/null; then kind=container; elif systemd-detect-virt -vq 2>/dev/null; then kind=vm; fi
  fi
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  [ -z "$ip" ] && ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  have nvidia-smi && gpu=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1)
  printf '{"hostname":%s,"platform":"linux","osId":%s,"osName":%s,"osVersion":%s,"kernel":%s,"arch":%s,"kind":"%s","ip":%s,"cores":%s,"ramMb":%s,"gpu":%s,"uptimeSec":%s}' \
    "$(json_str "$(uname -n)")" "$(json_str "$(os_field ID)")" "$(json_str "$(os_field PRETTY_NAME)")" "$(json_str "$(os_field VERSION_ID)")" \
    "$(json_str "$(uname -r)")" "$(json_str "$(uname -m)")" "$kind" "$(json_str "$ip")" "$(num "$(nproc 2>/dev/null)")" \
    "$(num "$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo)")" "$(json_str "$gpu")" "$(num "$(awk '{printf "%d", $1}' /proc/uptime)")"
}

ports_json() {
  have ss || { printf '[]'; return; }
  ss -H -tln 2>/dev/null | awk '{a=$4; i=match(a, /:[0-9]+$/); if(i){addr=substr(a,1,i-1); port=substr(a,i+1); gsub(/[\[\]]/,"",addr); sub(/%.*/,"",addr); print port, addr}}' | sort -u |
    awk 'BEGIN{printf "["} {if(NR>1) printf ","; printf "{\"port\":%d,\"addr\":\"%s\"}", $1, $2} END{printf "]"}'
}

UPD_CACHE=""
updates_json() { # coûteux : recalculé au plus toutes les 6 h (ou sur demande)
  local f="$STATE/updates.json" now; now=$(date +%s)
  if [ -z "${FORCE_UPDATES:-}" ] && [ -f "$f" ] && [ $((now - $(stat -c %Y "$f"))) -lt 21600 ]; then cat "$f"; return; fi
  local pending=0 security=0 items='[]'
  if have apt-get; then
    local sim; sim=$(LC_ALL=C apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst' || true)
    pending=$(printf '%s' "$sim" | grep -c '^Inst' || true); security=$(printf '%s' "$sim" | grep -ci 'securi' || true)
    # Détail des mises à jour de sécurité : « Inst paquet [version actuelle] (nouvelle version dépôt [arch]) »
    items=$(printf '%s\n' "$sim" | grep -i 'securi' | head -n 200 | awk '{
      pkg=$2; from=""; to="";
      if ($3 ~ /^\[/) { from=$3; gsub(/[][]/, "", from) }
      if (match($0, /\([^ )]+/)) to=substr($0, RSTART+1, RLENGTH-1);
      gsub(/["\\]/, "", pkg); gsub(/["\\]/, "", from); gsub(/["\\]/, "", to);
      printf "%s{\"pkg\":\"%s\",\"from\":\"%s\",\"to\":\"%s\"}", (n++ ? "," : "["), pkg, from, to }
      END { if (!n) printf "["; printf "]" }')
  elif have dnf; then
    pending=$(dnf -q --cacheonly check-update 2>/dev/null | grep -cE '^[A-Za-z0-9_.+-]+\.[a-z0-9_]+ ' || true)
    local upi; upi=$(dnf -q --cacheonly updateinfo list --security --with-cve 2>/dev/null || true)
    security=$(printf '%s' "$upi" | awk 'NF>=3{print $3}' | sort -u | grep -c . || true)
    # « CVE-AAAA-NNNN  Important/Sec.  paquet-version.arch »
    items=$(printf '%s\n' "$upi" | awk 'NF>=3 && $1 ~ /^CVE-/' | head -n 300 | awk '{
      sev=$2; sub(/\/.*/, "", sev); gsub(/["\\]/, "");
      printf "%s{\"cve\":\"%s\",\"severity\":\"%s\",\"pkg\":\"%s\"}", (n++ ? "," : "["), $1, sev, $3 }
      END { if (!n) printf "["; printf "]" }')
  fi
  UPD_CACHE=$(printf '{"pending":%s,"security":%s,"items":%s}' "$(num "$pending")" "$(num "$security")" "${items:-[]}")
  printf '%s' "$UPD_CACHE" > "$f" 2>/dev/null; printf '%s' "$UPD_CACHE"; FORCE_UPDATES=""
}

packages_count() { if have dpkg-query; then dpkg-query -f '.\n' -W 2>/dev/null | wc -l; elif have rpm; then rpm -qa 2>/dev/null | wc -l; else echo 0; fi; }

sshd_opt() { # première valeur effective (les fichiers .d sont inclus en tête sur Debian/Ubuntu/RHEL 9)
  cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | awk -v k="$1" 'tolower($1)==tolower(k){print tolower($2); exit}'
}
check() { printf '{"id":"%s","status":"%s","detail":%s}' "$1" "$2" "$(json_str "${3:-}")"; }

checks_json() {
  local out=() v
  if [ -x /usr/sbin/sshd ] || [ -f /etc/ssh/sshd_config ]; then
    v=$(sshd_opt PermitRootLogin); [ "$v" = yes ] && out+=("$(check lnx.ssh.root fail 'PermitRootLogin yes')") || out+=("$(check lnx.ssh.root pass)")
    v=$(sshd_opt PasswordAuthentication); [ "$v" = no ] && out+=("$(check lnx.ssh.password pass)") || out+=("$(check lnx.ssh.password fail "PasswordAuthentication ${v:-yes (défaut)}")")
  fi
  if grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf || systemctl is-active -q firewalld 2>/dev/null || systemctl is-active -q nftables 2>/dev/null; then
    out+=("$(check lnx.firewall pass)"); else out+=("$(check lnx.firewall fail 'Aucun service pare-feu actif (ufw, firewalld, nftables).')"); fi
  local sec; sec=$(printf '%s' "${UPD_CACHE:-$(cat "$STATE/updates.json" 2>/dev/null)}" | sed -n 's/.*"security":\([0-9]*\).*/\1/p')
  if [ "${sec:-0}" -gt 0 ] 2>/dev/null; then out+=("$(check lnx.updates.security fail "$sec mise(s) à jour de sécurité en attente.")"); else out+=("$(check lnx.updates.security pass)"); fi
  if [ -f /etc/apt/apt.conf.d/20auto-upgrades ] && grep -qs 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades; then out+=("$(check lnx.autoupdates pass)")
  elif systemctl is-enabled -q dnf-automatic.timer 2>/dev/null || systemctl is-enabled -q dnf-automatic-install.timer 2>/dev/null; then out+=("$(check lnx.autoupdates pass)")
  else out+=("$(check lnx.autoupdates fail)"); fi
  systemctl is-active -q auditd 2>/dev/null && out+=("$(check lnx.auditd pass)") || out+=("$(check lnx.auditd fail)")
  [ -f /var/run/reboot-required ] && out+=("$(check lnx.reboot fail "$(head -c 200 /var/run/reboot-required.pkgs 2>/dev/null | tr '\n' ' ')")") || out+=("$(check lnx.reboot pass)")
  v=$(awk -F: '$3==0 && $1!="root"{printf "%s ", $1}' /etc/passwd); [ -n "$v" ] && out+=("$(check lnx.uid0 fail "Comptes : $v")") || out+=("$(check lnx.uid0 pass)")
  v=$(stat -c %a /etc/shadow 2>/dev/null); case "$v" in *[1-7]) out+=("$(check lnx.shadow fail "Permissions actuelles : $v")") ;; ?*) out+=("$(check lnx.shadow pass)") ;; esac
  local IFS=,; printf '[%s]' "${out[*]}"
}

journal_json() {
  have journalctl || { printf '[]'; return; }
  local args=() cur out next
  cur=$(cat "$STATE/journal.cursor" 2>/dev/null)
  if [ -n "$cur" ]; then args=(--after-cursor="$cur"); else args=(--since=-1h); fi
  # Avertissements et plus graves, plus tous les messages d'authentification (facilités auth / authpriv).
  out=$(journalctl -q --no-pager -o json -n 1000 --show-cursor "${args[@]}" \
    --output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_PID,_SYSTEMD_UNIT,__REALTIME_TIMESTAMP \
    PRIORITY=0 PRIORITY=1 PRIORITY=2 PRIORITY=3 PRIORITY=4 + SYSLOG_FACILITY=4 + SYSLOG_FACILITY=10 2>/dev/null)
  next=$(printf '%s\n' "$out" | sed -n 's/^-- cursor: //p' | tail -1)
  [ -n "$next" ] && printf '%s' "$next" > "$STATE/journal.cursor.next"
  printf '%s\n' "$out" | grep '^{' | awk 'BEGIN{printf "["} {if(NR>1) printf ","; printf "%s", $0} END{printf "]"}'
}

# Journaux des outils installés depuis le catalogue (fichiers lisibles par le groupe adm) : alertes Suricata, bannissements Fail2ban.
tail_new() { # $1 = fichier, $2 = nom de l'état → nouvelles lignes depuis la dernière lecture (rotation gérée)
  local f="$1" st="$STATE/$2.offset" size off
  [ -r "$f" ] || return 0
  size=$(stat -c %s "$f" 2>/dev/null || echo 0); off=$(cat "$st" 2>/dev/null || echo "")
  if [ -z "$off" ]; then printf '%s' "$size" > "$st"; return 0; fi  # premier passage : l'historique n'est pas relu
  [ "$size" -lt "$off" ] && off=0
  tail -c +"$((off + 1))" "$f" 2>/dev/null | head -c 2000000
  printf '%s' "$size" > "$st"
}
jfield() { sed -n "s/.*\"$1\":\"\{0,1\}\([^\",}]*\).*/\1/p" | head -1; }
extra_logs() {
  local line sig sev src dst pri out=() n=0
  while IFS= read -r line; do
    case "$line" in *'"event_type":"alert"'*) ;; *) continue ;; esac
    sig=$(printf '%s' "$line" | sed -n 's/.*"signature":"\([^"]*\)".*/\1/p'); sev=$(printf '%s' "$line" | jfield severity)
    src=$(printf '%s' "$line" | jfield src_ip); dst=$(printf '%s' "$line" | jfield dest_ip)
    case "${sev:-3}" in 1) pri=2 ;; 2) pri=3 ;; *) pri=4 ;; esac
    out+=("{\"MESSAGE\":$(json_str "Alerte IDS : $sig ($src -> $dst) severite ${sev:-3}"),\"PRIORITY\":\"$pri\",\"SYSLOG_IDENTIFIER\":\"suricata\"}")
    n=$((n + 1)); [ $n -ge 500 ] && break
  done < <(tail_new /var/log/suricata/eve.json suricata)
  while IFS= read -r line; do
    case "$line" in *' Ban '*|*' Unban '*) ;; *) continue ;; esac
    out+=("{\"MESSAGE\":$(json_str "${line#*]: }"),\"PRIORITY\":\"4\",\"SYSLOG_IDENTIFIER\":\"fail2ban\"}")
  done < <(tail_new /var/log/fail2ban.log fail2ban)
  local IFS=,; printf '%s' "${out[*]}"
}

# ---------------------------------------------------------------- Installations du catalogue (liste blanche)
pkg_family() { if have apt-get; then echo apt; elif have dnf; then echo dnf; elif have yum; then echo yum; else echo none; fi; }
recipe_pkgs() { # $1 = outil, $2 = famille → paquets officiels de la distribution
  case "$1:$2" in
    suricata:*) echo suricata ;;
    fail2ban:*) echo fail2ban ;;
    crowdsec:apt) echo crowdsec ;;
    lynis:*) echo lynis ;;
    auditd:apt) echo auditd ;; auditd:*) echo audit ;;
    clamav:apt) echo "clamav clamav-freshclam" ;; clamav:*) echo "clamav clamav-update" ;;
    node-exporter:apt) echo prometheus-node-exporter ;; node-exporter:*) echo golang-github-prometheus-node-exporter ;;
    zabbix-agent2:*) echo zabbix-agent2 ;;
    nmap:*) echo nmap ;;
    gitleaks:apt) echo gitleaks ;;
    rkhunter:*) echo rkhunter ;;
    autoupdates:apt) echo unattended-upgrades ;; autoupdates:*) echo dnf-automatic ;;
    *) return 1 ;;
  esac
}
recipe_service() {
  case "$1:$2" in
    suricata:*) echo suricata ;; fail2ban:*) echo fail2ban ;; crowdsec:*) echo crowdsec ;; auditd:*) echo auditd ;;
    clamav:*) echo clamav-freshclam ;;
    node-exporter:apt) echo prometheus-node-exporter ;; node-exporter:*) echo node_exporter ;;
    zabbix-agent2:*) echo zabbix-agent2 ;; autoupdates:apt) echo unattended-upgrades ;; autoupdates:*) echo dnf-automatic-install.timer ;;
  esac
}
# Côté agent (sans privilège) : dépose la demande ; le service root sygnx-pkg l'exécute.
pkg_request() { # $1 = id de tâche, $2 = install|remove, $3 = outil
  [ -f /etc/systemd/system/sygnx-pkg.path ] || { echo "Agent à mettre à jour (sudo sygnx-agent install --force) pour installer depuis le catalogue."; return 1; }
  recipe_pkgs "$3" "$(pkg_family)" >/dev/null || { echo "Outil non disponible pour cette distribution : $3"; return 1; }
  [ -e "$STATE/pkg.req" ] && { echo "Une installation est déjà en cours sur cette machine."; return 1; }
  printf '%s %s %s\n' "$1" "$2" "$3" > "$STATE/pkg.req.tmp" && mv -f "$STATE/pkg.req.tmp" "$STATE/pkg.req"
}
pkg_poll() { [ -s "$STATE/pkg.res" ] && JOB_RESULTS="${JOB_RESULTS:+$JOB_RESULTS,}$(cat "$STATE/pkg.res")"; return 0; }
# Changement d'identité (nom, adresse IP) : même canal que le catalogue, exécuté par le service root.
identity_request() { # $1 = id de tâche, $2 = hostname|ip, $3 = valeur
  [ -f /etc/systemd/system/sygnx-pkg.path ] || { echo "Agent à mettre à jour (sudo sygnx-agent install --force) pour appliquer ce changement."; return 1; }
  [ -e "$STATE/pkg.req" ] && { echo "Une autre opération est déjà en cours sur cette machine."; return 1; }
  printf '%s %s %s\n' "$1" "$2" "$3" > "$STATE/pkg.req.tmp" && mv -f "$STATE/pkg.req.tmp" "$STATE/pkg.req"
}
ip2int() { local IFS=.; local a b c d; read -r a b c d <<< "$1"; echo $(( (a << 24) + (b << 16) + (c << 8) + d )); }
valid_ipv4() {
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  local o; for o in "${BASH_REMATCH[@]:1}"; do [[ "$o" =~ ^0[0-9] ]] && return 1; [ "$o" -le 255 ] || return 1; done
}
server_reachable() { # la machine joint-elle encore la console ? (6 essais sur 30 s)
  local i; for i in 1 2 3 4 5 6; do curl "${CURL_OPTS[@]}" --retry 0 --max-time 5 -o /dev/null "$SYGNX_URL/healthz" 2>/dev/null && return 0; sleep 5; done; return 1
}
set_hostname_root() {
  local new=$1 old; old=$(uname -n)
  [[ "$new" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || { echo "Nom invalide : $new (lettres minuscules, chiffres et tirets, 63 caractères au plus)."; return 1; }
  [ "$new" = "$old" ] && { echo "La machine s'appelle déjà $new."; return 0; }
  if have hostnamectl; then hostnamectl set-hostname "$new" || { echo "hostnamectl a refusé le nom $new."; return 1; }
  else printf '%s\n' "$new" > /etc/hostname && hostname "$new" || return 1; fi
  # /etc/hosts associe souvent l'ancien nom à 127.0.1.1 : sans mise à jour, sudo devient lent.
  if grep -qwF "$old" /etc/hosts 2>/dev/null; then
    cp -p /etc/hosts /etc/hosts.sygnx-bak
    # Réécriture sur place (même inode) : fonctionne aussi quand /etc/hosts est un montage (conteneurs).
    local re=${old//./\\.}; sed -E "s/(^|[[:space:]])${re}([[:space:]]|$)/\1${new}\2/g; s/(^|[[:space:]])${re}\./\1${new}./g" /etc/hosts.sygnx-bak > /etc/hosts
  fi
  echo "Nom de la machine : $old → $new. Ancien /etc/hosts conservé dans /etc/hosts.sygnx-bak."
}
set_ip_root() {
  local new=$1 route dev gw cur src pfx mask n s all hp dns
  valid_ipv4 "$new" || { echo "Adresse IPv4 invalide : $new"; return 1; }
  route=$(ip -4 route show default 2>/dev/null | head -1)
  dev=$(awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' <<< "$route")
  gw=$(awk '{for(i=1;i<NF;i++) if($i=="via"){print $(i+1); exit}}' <<< "$route")
  [ -n "$dev" ] && [ -n "$gw" ] || { echo "Aucune route par défaut : impossible de savoir quelle interface modifier."; return 1; }
  cur=$(ip -o -4 addr show dev "$dev" scope global 2>/dev/null | awk '{print $4; exit}')
  src=${cur%/*}; pfx=${cur#*/}
  [ -n "$src" ] && [ -n "$pfx" ] || { echo "Aucune adresse IPv4 sur $dev."; return 1; }
  [ "$new" = "$src" ] && { echo "La machine a déjà l'adresse $new."; return 0; }
  mask=$(( pfx == 0 ? 0 : (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF )); n=$(ip2int "$new"); s=$(ip2int "$src"); all=$(( ~mask & 0xFFFFFFFF )); hp=$(( n & all ))
  [ $(( n & mask )) = $(( s & mask )) ] || { echo "$new n'est pas dans le sous-réseau de $dev ($cur). Pour changer de réseau, changez d'abord le VLAN ou le DHCP, puis l'adresse."; return 1; }
  { [ "$hp" = 0 ] || [ "$hp" = "$all" ]; } && { echo "$new est l'adresse du réseau ou de diffusion de $cur."; return 1; }
  [ "$new" = "$gw" ] && { echo "$new est l'adresse de la passerelle."; return 1; }
  if ping -c 2 -W 1 "$new" >/dev/null 2>&1; then echo "L'adresse $new répond déjà sur le réseau : elle est utilisée par une autre machine."; return 1; fi
  local apply revert how
  if have nmcli && nmcli -t -f RUNNING general 2>/dev/null | grep -q running && nmcli -g GENERAL.CONNECTION device show "$dev" 2>/dev/null | grep -q .; then
    local con om oa og od; con=$(nmcli -g GENERAL.CONNECTION device show "$dev")
    dns=$(nmcli -g IP4.DNS device show "$dev" 2>/dev/null | sed 's/ | /,/g')
    om=$(nmcli -g ipv4.method con show "$con"); oa=$(nmcli -g ipv4.addresses con show "$con" | sed 's/ //g'); og=$(nmcli -g ipv4.gateway con show "$con"); od=$(nmcli -g ipv4.dns con show "$con" | sed 's/ //g')
    how="NetworkManager (connexion « $con »)"
    apply() { nmcli con mod "$con" ipv4.method manual ipv4.addresses "$new/$pfx" ipv4.gateway "$gw" ${dns:+ipv4.dns "$dns"} && nmcli con up "$con" >/dev/null; }
    revert() { nmcli con mod "$con" ipv4.method "$om" ipv4.addresses "$oa" ipv4.gateway "$og" ipv4.dns "$od" && nmcli con up "$con" >/dev/null; }
  elif [ -d /etc/netplan ] && have netplan; then
    local f="/etc/netplan/99-sygnx-$dev.yaml" had=0
    dns=$(resolvectl dns "$dev" 2>/dev/null | sed 's/^[^:]*: *//; s/ \+/, /g')
    [ -f "$f" ] && { cp -p "$f" "$f.sygnx-bak"; had=1; }
    how="netplan ($f)"
    apply() {
      { printf 'network:\n  version: 2\n  ethernets:\n    %s:\n      dhcp4: false\n      addresses: [%s/%s]\n      routes:\n        - to: default\n          via: %s\n' "$dev" "$new" "$pfx" "$gw"
        if [ -n "$dns" ]; then printf '      nameservers:\n        addresses: [%s]\n' "$dns"; fi; } > "$f"
      chmod 600 "$f"
      netplan generate 2>&1 || { echo "Configuration netplan refusée : aucun changement appliqué."; return 1; }
      netplan apply
    }
    revert_files() { if [ "$had" = 1 ]; then mv -f "$f.sygnx-bak" "$f"; else rm -f "$f"; fi; }
    revert() { revert_files; netplan apply; }
  else
    echo "Configuration réseau non gérée automatiquement sur cette machine (ni NetworkManager ni netplan)."
    echo "À faire à la main : remplacer $src par $new (préfixe /$pfx, passerelle $gw) dans la configuration de $dev."
    return 1
  fi
  echo "Interface $dev : $src/$pfx → $new/$pfx, passerelle $gw, via $how."
  if ! apply; then echo "Échec de l'application : retour à $src."; revert; return 1; fi
  sleep 3
  if ! ip -o -4 addr show dev "$dev" | grep -q " $new/"; then echo "La nouvelle adresse n'apparaît pas sur $dev : retour à $src."; revert; return 1; fi
  if ! server_reachable; then echo "La machine ne joint plus Sygnx avec $new : retour automatique à $src."; revert; return 1; fi
  if [ -n "${f:-}" ] && [ -f "$f.sygnx-bak" ]; then rm -f "$f.sygnx-bak"; fi
  echo "Adresse appliquée et vérifiée : la machine joint Sygnx avec $new."
}

# Côté root (service sygnx-pkg, déclenché par la présence de la demande).
cmd_pkg() {
  require_root
  local req id action recipe fam pkgs svc out="" rc=0
  req=$(head -c 300 "$STATE/pkg.req" 2>/dev/null); rm -f "$STATE/pkg.req"
  read -r id action recipe <<< "$req"
  case "$id" in jb_*) ;; *) exit 0 ;; esac
  case "$id" in *[!A-Za-z0-9_-]*) exit 0 ;; esac
  case "$action" in
    install|remove) ;;
    hostname|ip)
      load_conf
      if [ "$action" = hostname ]; then out=$(set_hostname_root "$recipe" 2>&1); rc=$?; else out=$(set_ip_root "$recipe" 2>&1); rc=$?; fi
      printf '{"id":"%s","exitCode":%s,"output":%s}' "$id" "$rc" "$(json_str "$(printf '%s' "$out" | tail -c 3000)")" > "$STATE/pkg.res.tmp"
      chown "$SVC_USER":"$SVC_USER" "$STATE/pkg.res.tmp" 2>/dev/null; mv -f "$STATE/pkg.res.tmp" "$STATE/pkg.res"
      log "identité : $action $recipe → code $rc"; exit 0 ;;
    *) exit 0 ;;
  esac
  fam=$(pkg_family)
  if ! pkgs=$(recipe_pkgs "$recipe" "$fam"); then out="Outil non autorisé ou indisponible : $recipe"; rc=1
  else
    svc=$(recipe_service "$recipe" "$fam")
    export DEBIAN_FRONTEND=noninteractive
    if [ "$action" = install ]; then
      # shellcheck disable=SC2086
      case "$fam" in
        apt) out=$( { timeout 900 apt-get update -q && timeout 1200 apt-get install -y -q $pkgs; } 2>&1 ); rc=$? ;;
        dnf|yum) out=$( { "$fam" install -y -q epel-release >/dev/null 2>&1 || true; timeout 1500 "$fam" install -y -q $pkgs; } 2>&1 ); rc=$? ;;
        *) out="Gestionnaire de paquets non pris en charge"; rc=1 ;;
      esac
      if [ $rc = 0 ]; then
        if [ -n "$svc" ]; then systemctl enable --now "$svc" >/dev/null 2>&1 || true; fi
        case "$recipe" in
          suricata) if [ -d /var/log/suricata ]; then chgrp adm /var/log/suricata /var/log/suricata/*.json 2>/dev/null; chmod 2750 /var/log/suricata; chmod g+r /var/log/suricata/*.json 2>/dev/null; fi
            out="$out"$'\n'"Les alertes Suricata (eve.json) sont remontées dans Sygnx." ;;
          lynis) out="$out"$'\n'"$(timeout 900 lynis audit system --quick --no-colors 2>/dev/null | grep -E 'Hardening index|Tests performed|Warnings|Suggestions' | head -8)" ;;
          rkhunter) rkhunter --propupd -q >/dev/null 2>&1 || true ;;
        esac
      fi
    else
      if [ -n "$svc" ]; then systemctl disable --now "$svc" >/dev/null 2>&1 || true; fi
      # shellcheck disable=SC2086
      case "$fam" in apt) out=$(timeout 900 apt-get remove -y -q $pkgs 2>&1); rc=$? ;; dnf|yum) out=$(timeout 900 "$fam" remove -y -q $pkgs 2>&1); rc=$? ;; *) rc=1 ;; esac
    fi
  fi
  local head; if [ $rc = 0 ]; then head="$action $recipe : terminé."; else head="$action $recipe : échec (code $rc)."; fi
  printf '{"id":"%s","exitCode":%s,"output":%s}' "$id" "$rc" "$(json_str "$head"$'\n'"$(printf '%s' "$out" | tail -c 3000)")" > "$STATE/pkg.res.tmp"
  chown "$SVC_USER":"$SVC_USER" "$STATE/pkg.res.tmp" 2>/dev/null; mv -f "$STATE/pkg.res.tmp" "$STATE/pkg.res"
  log "catalogue : $action $recipe → code $rc"
}

# ---------------------------------------------------------------- Rapport
JOB_RESULTS=""
build_report() { # $1 = full (inventaire complet) ou vide
  printf '{"agent":{"version":"%s"},"metrics":%s' "$AGENT_VERSION" "$(metrics_json)"
  if [ "${1:-}" = full ]; then
    local upd; upd=$(updates_json); UPD_CACHE=$upd
    printf ',"host":%s,"ports":%s,"updates":%s,"packages":%s,"checks":%s' "$(host_json)" "$(ports_json)" "$upd" "$(num "$(packages_count | tr -d ' ')")" "$(checks_json)"
  fi
  local jn ex; jn=$(journal_json); ex=$(extra_logs)
  if [ -n "$ex" ]; then [ "$jn" = "[]" ] && jn="[$ex]" || jn="${jn%]},$ex]"; fi
  printf ',"journal":%s' "$jn"
  [ -n "$JOB_RESULTS" ] && printf ',"jobResults":[%s]' "$JOB_RESULTS"
  printf '}'
}

post_report() { # écrit la réponse dans $STATE/resp ; retourne le code HTTP
  local body="$STATE/report.json" code
  build_report "${1:-}" > "$body"
  code=$(curl "${CURL_OPTS[@]}" -o "$STATE/resp" -w '%{http_code}' -H @"$ETC/auth.hdr" -H 'Content-Type: application/json' --data-binary @"$body" "$SYGNX_URL/api/agent/report" 2>>"$STATE/agent.err") || code=000
  rm -f "$body"
  # Le curseur du journal n'avance qu'une fois les événements acceptés : rien n'est perdu si le serveur est injoignable.
  [ "$code" = 200 ] && [ -s "$STATE/journal.cursor.next" ] && mv -f "$STATE/journal.cursor.next" "$STATE/journal.cursor"
  printf '%s' "$code"
}

run_jobs() {
  JOB_RESULTS=""
  local jobs; jobs=$(grep -o '"id":"jb_[A-Za-z0-9_-]*","action":"[a-z0-9:.-]*"' "$STATE/resp" 2>/dev/null || true)
  [ -z "$jobs" ] && return 1
  local line id action out rc res=()
  while IFS= read -r line; do
    id=$(printf '%s' "$line" | sed 's/.*"id":"\([^"]*\)".*/\1/'); action=$(printf '%s' "$line" | sed 's/.*"action":"\([^"]*\)".*/\1/')
    rc=0
    case "$action" in
      refresh) out="Inventaire et contrôles rafraîchis." ;;
      updates-check) FORCE_UPDATES=1; out="Mises à jour : $(updates_json)" ;;
      logs-flush) out="Journaux envoyés." ;;
      set-hostname:*) if out=$(identity_request "$id" hostname "${action#*:}"); then log "tâche $id ($action) → transmise au service root"; continue; else rc=1; fi ;;
      set-ip:*) if out=$(identity_request "$id" ip "${action#*:}"); then log "tâche $id ($action) → transmise au service root"; continue; else rc=1; fi ;;
      install:*|remove:*)
        if out=$(pkg_request "$id" "${action%%:*}" "${action#*:}"); then log "tâche $id ($action) → transmise au service d'installation"; continue; else rc=1; fi ;;
      *) out="Action non autorisée par l'agent : $action"; rc=1 ;;  # liste blanche côté agent aussi
    esac
    log "tâche $id ($action) → code $rc"
    res+=("{\"id\":\"$id\",\"exitCode\":$rc,\"output\":$(json_str "$out")}")
  done <<< "$jobs"
  local IFS=,; JOB_RESULTS="${res[*]}"
  return 0
}

load_conf() {
  [ -r "$ETC/agent.conf" ] || die "Agent non enrôlé (fichier $ETC/agent.conf absent). Lancez : sudo sygnx-agent install"
  # shellcheck disable=SC1091
  . "$ETC/agent.conf"
  [ -r "$ETC/auth.hdr" ] || die "Secret de l'agent illisible ($ETC/auth.hdr)."
  set_curl_opts
}

cmd_run() {
  load_conf
  local interval="${INTERVAL:-30}" failures=0 last_full=0 now code full
  log "démarrage (version $AGENT_VERSION, serveur $SYGNX_URL)"
  while :; do
    now=$(date +%s); full=""
    [ $((now - last_full)) -ge 600 ] && full=full
    pkg_poll; [ -n "$JOB_RESULTS" ] && full=full
    code=$(post_report "$full")
    case "$code" in
      200)
        failures=0; [ -n "$full" ] && last_full=$now
        [ -n "$JOB_RESULTS" ] && rm -f "$STATE/pkg.res"
        JOB_RESULTS=""
        local iv; iv=$(sed -n 's/.*"interval":\([0-9]*\).*/\1/p' "$STATE/resp"); [ -n "$iv" ] && interval=$iv
        if run_jobs; then last_full=0; code=$(post_report full); [ "$code" = 200 ] && last_full=$(date +%s); JOB_RESULTS=""; fi ;;
      410) log "agent révoqué par la console : arrêt. Désinstallez-le avec « sudo sygnx-agent uninstall »."; exit 78 ;;
      401) log "authentification refusée (secret invalide) : réenrôlez la machine."; exit 78 ;;
      *) failures=$((failures + 1)); log "envoi impossible (HTTP $code, échec n°$failures) : $(tail -1 "$STATE/agent.err" 2>/dev/null)" ;;
    esac
    local wait=$interval; [ $failures -gt 0 ] && wait=$(( interval * (2 ** (failures > 4 ? 4 : failures)) )); [ "$wait" -gt 600 ] && wait=600
    sleep "$wait"
  done
}

# ---------------------------------------------------------------- Installation
require_root() { [ "$(id -u)" = 0 ] || die "cette commande doit être lancée en root (sudo)."; }

cmd_install() {
  require_root
  local force="${SYGNX_FORCE:-0}"
  while [ $# -gt 0 ]; do case "$1" in --url) SYGNX_URL="$2"; shift 2 ;; --token) SYGNX_TOKEN="$2"; shift 2 ;; --force) force=1; shift ;; *) die "option inconnue : $1" ;; esac; done
  # Idempotent (GPO, Ansible, cron…) : une machine déjà enrôlée n'est pas réinstallée, sauf --force.
  if [ "$force" != 1 ] && [ -s "$ETC/auth.hdr" ] && systemctl is-enabled -q sygnx-agent.service 2>/dev/null; then
    log "agent déjà installé et enrôlé : rien à faire (--force pour réinstaller)."; exit 0
  fi
  [ -n "$SYGNX_URL" ] || die "adresse de la console manquante (SYGNX_URL ou --url)."
  [ -n "$SYGNX_TOKEN" ] || die "jeton d'enrôlement manquant (SYGNX_TOKEN ou --token)."
  SYGNX_URL="${SYGNX_URL%/}"
  have curl || die "curl est requis (apt-get install curl / dnf install curl)."
  have systemctl && [ -d /run/systemd/system ] || die "systemd est requis."
  set_curl_opts

  log "installation de l'agent $AGENT_VERSION vers $SYGNX_URL"
  id "$SVC_USER" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$STATE" --shell /usr/sbin/nologin "$SVC_USER" 2>/dev/null || useradd -r -M -d "$STATE" -s /sbin/nologin "$SVC_USER"
  for g in systemd-journal adm; do getent group "$g" >/dev/null && usermod -aG "$g" "$SVC_USER"; done
  install -d -m 0750 -o root -g "$SVC_USER" "$ETC"
  install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$STATE"

  # Copie de l'agent : depuis ce fichier s'il est local, sinon téléchargé depuis la console.
  local tmp; tmp=$(mktemp)
  if [ -f "$0" ] && grep -q SYGNX_AGENT_SCRIPT "$0" 2>/dev/null; then cp "$0" "$tmp"
  else curl "${CURL_OPTS[@]}" -f -o "$tmp" "$SYGNX_URL/agent/sygnx-agent.sh" || die "téléchargement de l'agent impossible."; fi
  grep -q SYGNX_AGENT_SCRIPT "$tmp" || die "fichier d'agent invalide."
  # Le binaire installé ne garde aucun jeton : les valeurs préconfigurées sont neutralisées.
  sed -e 's/^SYGNX_TOKEN=.*/SYGNX_TOKEN="${SYGNX_TOKEN:-}"/' "$tmp" > "$BIN.new" && install -m 0755 -o root -g root "$BIN.new" "$BIN" && rm -f "$BIN.new" "$tmp"

  # Enrôlement (une seule fois ; une réinstallation remplace l'ancien enregistrement côté console).
  local body resp; body=$(printf '{"token":%s,"agent":{"version":"%s"},"host":%s}' "$(json_str "$SYGNX_TOKEN")" "$AGENT_VERSION" "$(host_json)")
  local code; code=$(printf '%s' "$body" | curl "${CURL_OPTS[@]}" -o "$tmp.resp" -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @- "$SYGNX_URL/api/agent/enroll") || code=000
  resp=$(cat "$tmp.resp" 2>/dev/null); rm -f "$tmp.resp"
  [ "$code" = 200 ] || die "$(enroll_error "$code" "$resp")"
  local aid secret interval
  aid=$(printf '%s' "$resp" | sed -n 's/.*"agentId":"\([A-Za-z0-9_-]*\)".*/\1/p'); secret=$(printf '%s' "$resp" | sed -n 's/.*"secret":"\([A-Za-z0-9_-]*\)".*/\1/p')
  interval=$(printf '%s' "$resp" | sed -n 's/.*"interval":\([0-9]*\).*/\1/p')
  [ -n "$aid" ] && [ -n "$secret" ] || die "réponse d'enrôlement inattendue."
  ( umask 027
    printf 'Authorization: Bearer %s.%s\n' "$aid" "$secret" > "$ETC/auth.hdr"
    { printf 'SYGNX_URL=%q\nAGENT_ID=%q\nINTERVAL=%q\n' "$SYGNX_URL" "$aid" "${interval:-30}"
      [ -n "${SYGNX_CA_FILE:-}" ] && printf 'SYGNX_CA_FILE=%q\n' "$SYGNX_CA_FILE"
      [ "${SYGNX_ALLOW_HTTP:-0}" = 1 ] && printf 'SYGNX_ALLOW_HTTP=1\n'; } > "$ETC/agent.conf" )
  chown root:"$SVC_USER" "$ETC/auth.hdr" "$ETC/agent.conf"; chmod 0640 "$ETC/auth.hdr" "$ETC/agent.conf"

  cat > "$UNIT" <<UNIT
[Unit]
Description=Agent Sygnx (supervision et sécurité)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SVC_USER
Group=$SVC_USER
ExecStart=$BIN run
Restart=always
RestartSec=15
RestartPreventExitStatus=78
# Durcissement : lecture seule du système, aucun privilège, aucune élévation possible.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=$STATE
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
MemoryMax=256M
CPUQuota=10%
Nice=10

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$UNIT"
  # Service d'installation (root) : déclenché par la demande déposée par l'agent, n'exécute que la liste blanche de ce script.
  cat > /etc/systemd/system/sygnx-pkg.path <<PUNIT
[Unit]
Description=Sygnx — demandes d'installation depuis le catalogue

[Path]
PathExists=$STATE/pkg.req

[Install]
WantedBy=multi-user.target
PUNIT
  cat > /etc/systemd/system/sygnx-pkg.service <<PUNIT
[Unit]
Description=Sygnx — installation d'un outil de la liste blanche

[Service]
Type=oneshot
ExecStart=$BIN pkg
TimeoutStartSec=3600
PUNIT
  chmod 0644 /etc/systemd/system/sygnx-pkg.path /etc/systemd/system/sygnx-pkg.service
  systemctl daemon-reload
  systemctl enable --now sygnx-pkg.path >/dev/null 2>&1 || log "service d'installation non activé : le catalogue ne pourra pas installer d'outils."
  systemctl enable --now sygnx-agent.service >/dev/null 2>&1 || die "démarrage du service impossible (journalctl -u sygnx-agent)."
  log "agent installé et enrôlé (identifiant $aid). La machine apparaît dans la console sous 1 minute."
}

cmd_uninstall() {
  require_root
  systemctl disable --now sygnx-agent.service sygnx-pkg.path >/dev/null 2>&1 || true
  rm -f "$UNIT" "$BIN" /etc/systemd/system/sygnx-pkg.path /etc/systemd/system/sygnx-pkg.service; systemctl daemon-reload 2>/dev/null || true
  rm -rf "$ETC" "$STATE"
  id "$SVC_USER" >/dev/null 2>&1 && userdel "$SVC_USER" 2>/dev/null || true
  log "agent désinstallé. Pensez à révoquer la machine dans la console (Inventaire › Agents)."
}

cmd_status() {
  systemctl --no-pager status sygnx-agent.service 2>/dev/null | head -5 || true
  [ -r "$ETC/agent.conf" ] && sed -n 's/^\(SYGNX_URL\|AGENT_ID\|INTERVAL\)=/  \1 = /p' "$ETC/agent.conf"
}

as_service_user() { # les fichiers d'état doivent rester la propriété du compte de service
  if [ "$(id -u)" = 0 ] && id "$SVC_USER" >/dev/null 2>&1; then exec runuser -u "$SVC_USER" -- "$BIN" "$@"; fi
}
cmd_once() { as_service_user once; load_conf; local code; code=$(post_report full); echo "HTTP $code"; cat "$STATE/resp" 2>/dev/null; echo; }
cmd_collect() { STATE=$(mktemp -d); build_report full; echo; rm -rf "$STATE"; }

case "${1:-}" in
  install) shift; cmd_install "$@" ;;
  uninstall) cmd_uninstall ;;
  status) cmd_status ;;
  run) as_service_user run; cmd_run ;;
  once) cmd_once ;;
  collect) cmd_collect ;;
  pkg) cmd_pkg ;;
  version|--version) echo "$AGENT_VERSION" ;;
  *) echo "Usage : sygnx-agent install|uninstall|status|once|collect|run|version" >&2; exit 2 ;;
esac
