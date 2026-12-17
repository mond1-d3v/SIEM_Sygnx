// Extrait les logos officiels (Iconify : logos, devicon, vscode-icons ; Simple Icons) dans src/assets/logos.ts
const fs = require('fs');
const sets = Object.fromEntries(['logos', 'devicon', 'vscode-icons'].map(s => [s, require(`@iconify-json/${s}/icons.json`)]));
const si = require('simple-icons');
const map = {
vmware: 'devicon:vsphere', vsphere: 'devicon:vsphere', docker: 'logos:docker-icon', kubernetes: 'logos:kubernetes',
  ubuntu: 'logos:ubuntu', debian: 'logos:debian', redhat: 'logos:redhat-icon', rocky: 'logos:rocky-linux-icon', pfsense: 'devicon:pfsense',
  opnsense: 'devicon:opnsense', gcp: 'logos:google-cloud', grafana: 'logos:grafana', prometheus: 'logos:prometheus',
  vault: 'logos:vault-icon', keycloak: 'devicon:keycloak', wireguard: 'devicon:wireguard', okta: 'logos:okta-icon', gitlab: 'logos:gitlab-icon',
  github: 'logos:github-icon', linux: 'logos:linux-tux', nginx: 'logos:nginx', postgresql: 'logos:postgresql', windows: 'logos:microsoft-windows-icon',
  ad: 'logos:microsoft-icon', microsoft: 'logos:microsoft-icon', azure: 'logos:azure-icon', aws: 'logos:aws', slack: 'logos:slack-icon', teams: 'logos:microsoft-teams',
  checkov: 'vscode-icons:file-type-checkov', ansible: 'logos:ansible', terraform: 'logos:terraform-icon', elastic: 'logos:elasticsearch',
  opensearch: 'logos:opensearch-icon', graylog: 'logos:graylog-icon', splunk: 'logos:splunk', kali: 'devicon:kalilinux', powershell: 'devicon:powershell',
  jira: 'logos:jira', pagerduty: 'logos:pagerduty-icon', mattermost: 'logos:mattermost-icon', cloudflare: 'logos:cloudflare-icon', zabbix: 'logos:zabbix',
  bash: 'logos:bash-icon', python: 'logos:python', haproxy: 'devicon:haproxy', mysql: 'logos:mysql-icon', redis: 'logos:redis',
  auth0: 'logos:auth0-icon', snyk: 'logos:snyk', sonarqube: 'logos:sonarqube', burp: 'devicon:burpsuite', datadog: 'logos:datadog-icon', sentry: 'logos:sentry-icon',
  newrelic: 'logos:new-relic-icon', jenkins: 'logos:jenkins', bitbucket: 'logos:bitbucket', servicenow: 'devicon:servicenow', confluence: 'logos:confluence',
  opsgenie: 'logos:opsgenie', discord: 'logos:discord-icon', dropbox: 'logos:dropbox', box: 'logos:box', salesforce: 'logos:salesforce', hubspot: 'logos:hubspot',
  zendesk: 'logos:zendesk-icon', sap: 'logos:sap', oracle: 'devicon:oracle', mongodb: 'logos:mongodb-icon', mariadb: 'logos:mariadb-icon', kafka: 'logos:kafka-icon',
  rabbitmq: 'logos:rabbitmq-icon', apache: 'devicon:apache', traefik: 'logos:traefik-proxy-icon', istio: 'devicon:istio', consul: 'logos:consul', nomad: 'logos:nomad-icon',
  puppet: 'logos:puppet-icon', chef: 'logos:chef', saltstack: 'logos:saltstack', wireshark: 'devicon:wireshark', osquery: 'logos:osquery', scaleway: 'devicon:scaleway',
  digitalocean: 'devicon:digitalocean', linode: 'logos:linode', ibm: 'logos:ibm', openstack: 'logos:openstack-icon', zoom: 'logos:zoom-icon', notion: 'logos:notion-icon',
  stripe: 'logos:stripe', wordpress: 'logos:wordpress-icon', fastly: 'logos:fastly', akamai: 'logos:akamai', envoy: 'logos:envoy-icon', sendgrid: 'logos:sendgrid-icon',
  google: 'logos:google-icon', apple: 'logos:apple', android: 'logos:android-icon', mikrotik: 'devicon:mikrotik', gws: 'logos:google-workspace',
};
const siMap = { trivy: 'siTrivy', proxmox: 'siProxmox', nvidia: 'siNvidia', veeam: 'siVeeam', metasploit: 'siMetasploit', owasp: 'siOwasp', fortinet: 'siFortinet', cisco: 'siCisco',
  bitwarden: 'siBitwarden', onepassword: 'si1password', qualys: 'siQualys', backblaze: 'siBackblaze', wasabi: 'siWasabi', synology: 'siSynology', qnap: 'siQnap',
  ubiquiti: 'siUbiquiti', kaspersky: 'siKaspersky', bitdefender: 'siBitdefender', trendmicro: 'siTrendmicro', malwarebytes: 'siMalwarebytes', keeper: 'siKeeper',
  ovh: 'siOvh', hetzner: 'siHetzner', nutanix: 'siNutanix', citrix: 'siCitrix', teamviewer: 'siTeamviewer', anydesk: 'siAnydesk', webex: 'siWebex', odoo: 'siOdoo',
  sage: 'siSage', f5: 'siF5', brevo: 'siBrevo', gmail: 'siGmail', okta2: 'siOkta' };
const png = { wazuh: 'wazuh', suricata: 'suricata', crowdsec: 'crowdsecurity', openvas: 'greenbone', fail2ban: 'fail2ban', nmap: 'nmap', hadolint: 'hadolint',
  kubescape: 'kubescape', grype: 'anchore', lynis: 'CISOfy', nuclei: 'projectdiscovery', gitleaks: 'gitleaks', pingcastle: 'netwrix', truenas: 'truenas', aqua: 'aquasecurity' };
// Seuls les produits avec lesquels Sygnx s'intègre réellement ont un logo ; les autres affichent un monogramme.
const KEEP = new Set(`ad ansible auth0 aws azure backblaze bitbucket bitwarden cisco citrix cloudflare crowdstrike digitalocean docker f5 fortinet gcp github
  gitlab hetzner jenkins jira jumpcloud keycloak kubernetes microsoft mikrotik nutanix okta openstack opsgenie oracle ovh pagerduty pfsense proxmox qualys
  scaleway sentinelone servicenow synology tenable terraform truenas ubiquiti veeam vmware windows zendesk slack teams mattermost discord webhook clamav
  crowdsec fail2ban gitleaks linux lynis nmap owasp prometheus suricata trivy zabbix ubuntu debian redhat rocky opnsense powershell bash`.split(/\s+/));
for (const m of [map, siMap, png]) for (const k of Object.keys(m)) if (!KEEP.has(k)) delete m[k];
const out = {};
for (const [k, ref] of Object.entries(map)) {
  const [s, n] = ref.split(':'); const set = sets[s]; const ic = set.icons[n];
  if (!ic) { console.error('missing', ref); continue; }
  const w = ic.width ?? set.width ?? 16, h = ic.height ?? set.height ?? 16;
  out[k] = { svg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${ic.left ?? 0} ${ic.top ?? 0} ${w} ${h}">${ic.body}</svg>`, ratio: +(w / h).toFixed(2) };
}
for (const [k, n] of Object.entries(siMap)) { const i = si[n]; if (!i) { console.error('missing', n); continue; } out[k] = { svg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#${i.hex}" d="${i.path}"/></svg>`, ratio: 1 }; }
// Chaque logo devient un fichier SVG servi par le site (mis en cache, chargé seulement s'il est affiché),
// au lieu d'être encodé dans le JavaScript principal.
fs.rmSync('public/brands', { recursive: true, force: true });
fs.mkdirSync('public/brands', { recursive: true });
for (const [k, v] of Object.entries(out)) fs.writeFileSync(`public/brands/${k}.svg`, v.svg);
const lines = Object.entries(out).map(([k, v]) => `  ${JSON.stringify(k)}: { src: '/brands/${k}.svg', ratio: ${v.ratio} },`);
for (const [k, f] of Object.entries(png)) lines.push(`  ${JSON.stringify(k)}: { src: '/logos/${f}.png', ratio: 1, raster: true },`);
fs.writeFileSync('src/assets/logos.ts', `// Logos des produits avec lesquels Sygnx s'intègre réellement (pilote, source de journaux, canal, outil du catalogue ou système pris en charge).\n// Généré par scripts/build-logos.cjs à partir de sa liste KEEP. Ne pas modifier à la main.\nexport interface Logo { src: string; ratio: number; raster?: boolean }\nexport const LOGOS: Record<string, Logo> = {\n${lines.join('\n')}\n};\n`);
console.log(Object.keys(out).length + Object.keys(png).length, 'logos', Object.entries(out).filter(([, v]) => v.ratio > 1.3).map(([k, v]) => k + ':' + v.ratio).join(' '));
