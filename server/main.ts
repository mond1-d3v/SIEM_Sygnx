// Serveur Sygnx : console web + API + réception des agents. Aucune dépendance (Node ≥ 22.13, SQLite intégré).
//   npm run build && npm run server
import './restore-boot.ts'; // en premier : applique une restauration en attente avant l'ouverture de la base
import { createServer as createHttp, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { existsSync } from 'node:fs';
import { AGENT_FILES, agentScript } from './agentfiles.ts';
import { join } from 'node:path';
import { config, VERSION } from './config.ts';
import { HttpError, clientIp, isHttps, match, send, serveFile, type Ctx } from './http.ts';
import { ensureSetupCode, registerAuthRoutes, usersCount } from './auth.ts';
import { registerAgentRoutes, registerConsoleAgentRoutes } from './agents.ts';
import { registerIncidentRoutes } from './incidents.ts';
import { registerConsoleRoutes } from './console.ts';
import { registerSettingsRoutes, startSettings } from './settings.ts';
import { registerConnectorRoutes, startConnectors } from './connectors.ts';
import { registerCatalogRoutes } from './catalog.ts';
import { registerProbeRoutes, startProbes } from './probes.ts';
import { registerExposureRoutes } from './exposure.ts';
import { registerKvRoutes } from './kv.ts';
import { startFeeds } from './vulns.ts';
import { registerTrivyRoutes } from './trivy.ts';
import { registerWebScanRoutes } from './webscan.ts';
import { registerNotifyRoutes, startNotify } from './notify.ts';
import { startGeo } from './geoip.ts';
import { registerSigmaRoutes, startSigma } from './sigma-store.ts';
import { registerOidcRoutes } from './oidc.ts';
import { registerResponseRoutes } from './response.ts';
import { registerArchiveRoutes, startArchive } from './archive.ts';
import { registerSealRoutes, startSeal } from './seal.ts';
import { registerPrivacyRoutes, startPrivacy } from './privacy.ts';
import { registerCoverageRoutes } from './coverage.ts';
import { registerMspRoutes, startMsp } from './msp.ts';
import { registerEcsRoutes } from './ecs.ts';
import { registerUpdateRoutes, startUpdates } from './updates.ts';
import { registerTlsRoutes, tlsMaterial, tlsEvents, bootHttps, type TlsMaterial } from './tls.ts';
import { registerIngestRoutes, startSyslog } from './ingest.ts';
import { registerAccessRoutes } from './access.ts';
import { registerVerifyRoutes } from './verify.ts';
import { registerApiKeyRoutes } from './apikeys.ts';
import { registerBackupRoutes } from './backup.ts';
import { restored } from './restore-apply.ts';
import { audit } from './audit.ts';
import { registerNis2Routes, startNis2 } from './nis2.ts';
import { prodHeaders } from '../security-headers.ts';
import { banner } from './banner.ts';

registerAuthRoutes();
registerAgentRoutes();
registerConsoleAgentRoutes();
registerConsoleRoutes();
registerIncidentRoutes();
registerNis2Routes();
registerVerifyRoutes();
registerApiKeyRoutes();
registerBackupRoutes();
if (restored) audit({ login: restored.stagedBy, category: 'config', action: 'Sauvegarde restaurée au démarrage', changes: [`Sauvegarde du ${restored.createdAt} (v${restored.version}, par ${restored.createdBy})`, `Anciennes données conservées : ${restored.previous}`], result: 'success' });
registerProbeRoutes();
registerExposureRoutes();
registerKvRoutes();
registerTrivyRoutes();
registerWebScanRoutes();
registerNotifyRoutes();
registerTlsRoutes();
registerIngestRoutes();
registerAccessRoutes();
registerSettingsRoutes();
registerSigmaRoutes();
registerOidcRoutes();
registerResponseRoutes();
registerArchiveRoutes();
registerSealRoutes();
registerPrivacyRoutes();
registerCoverageRoutes();
registerMspRoutes();
registerEcsRoutes();
registerConnectorRoutes();
registerCatalogRoutes();


async function handle(req: IncomingMessage, res: ServerResponse) {
  const https = isHttps(req);
  const host = String(req.headers.host ?? 'localhost').replace(/[^A-Za-z0-9.:[\]-]/g, '').slice(0, 255);
  const url = new URL(req.url ?? '/', `http://${host}`);
  const c: Ctx = {
    req, res, method: req.method ?? 'GET', path: url.pathname, query: url.searchParams, params: {},
    ip: clientIp(req), https, origin: `${https ? 'https' : 'http'}://${host}`,
  };
  const headers = prodHeaders(https);
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);

  try {
    if (c.path === '/healthz') return send(res, 200, { ok: true, version: VERSION });

    if (c.path.startsWith('/api/')) {
      // Anti-CSRF (défense en profondeur) : toute requête de navigateur qui modifie doit venir de notre propre origine.
      const origin = req.headers.origin;
      if (c.method !== 'GET' && origin && origin !== c.origin && origin !== config.publicUrl) throw new HttpError(403, 'origine_refusee');
      const m = match(c.method, c.path);
      if (!m) throw new HttpError(c.method === 'GET' || c.method === 'POST' ? 404 : 405, 'introuvable');
      c.params = m.params;
      const out = await m.h(c);
      if (!res.headersSent) send(res, 200, out ?? { ok: true });
      return;
    }

    if (c.method !== 'GET' && c.method !== 'HEAD') throw new HttpError(405, 'methode_refusee');

    const agentFile = AGENT_FILES[c.path];
    if (agentFile) {
      const text = agentScript(agentFile);
      if (text === null) throw new HttpError(404, 'introuvable');
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-cache', 'Content-Disposition': `inline; filename="${agentFile.split('/').pop()}"` });
      res.end(c.method === 'HEAD' ? undefined : text);
      return;
    }
    if (c.path === '/.well-known/security.txt' && serveFile(c, config.distDir, c.path, {})) return;
    if (!c.path.split('/').some(p => p.startsWith('.')) && c.path !== '/' && serveFile(c, config.distDir, c.path, {})) return;
    // Application monopage (routage par #) : tout le reste renvoie index.html.
    if (serveFile(c, config.distDir, '/index.html', {})) return;
    send(res, 503, 'Console non compilée : lancez « npm run build ».');
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.code, message: e.message !== e.code ? e.message : undefined });
    console.error(new Date().toISOString(), c.method, c.path, e);
    if (!res.headersSent) send(res, 500, { error: 'erreur_interne' });
    else res.destroy();
  }
}

// Certificat : fichiers SYGNX_TLS_CERT / SYGNX_TLS_KEY, sinon certificat importé dans la console (Paramètres › Domaine & HTTPS).
const m0 = bootHttps ? tlsMaterial() : null;
const tls = m0 ? { cert: m0.cert, key: m0.key, minVersion: 'TLSv1.2' as const } : null;
// SYGNX_HOST peut lister plusieurs adresses séparées par des virgules (ex. « 127.0.0.1,10.0.0.5 »).
const hosts = config.host.split(',').map(h => h.trim()).filter(Boolean);
const servers = hosts.map(host => {
  const server = tls ? createHttps(tls, (q, r) => void handle(q, r)) : createHttp((q, r) => void handle(q, r));
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  server.listen(config.port, host, () => { if (process.env.SYGNX_BANNER === '0') console.log(`Sygnx ${VERSION} — console et API sur ${tls ? 'https' : 'http'}://${host.includes(':') ? `[${host}]` : host}:${config.port}`); });
  return server;
});
// Nouveau certificat importé : appliqué à chaud (sans couper les connexions) si le serveur parle déjà HTTPS.
tlsEvents.on('change', (m: TlsMaterial | null) => { if (tls && m) for (const x of servers) (x as ReturnType<typeof createHttps>).setSecureContext({ cert: m.cert, key: m.key, minVersion: 'TLSv1.2' }); });

const setup = ensureSetupCode();
const local = (h: string) => (h === '0.0.0.0' || h === '::' ? 'localhost' : h.includes(':') ? `[${h}]` : h);
setTimeout(() => banner({
  urls: config.publicUrl ? [config.publicUrl] : [...new Set(hosts.map(h => `${tls ? 'https' : 'http'}://${local(h)}:${config.port}`))],
  envAdmin: setup.envAdmin, setupCode: setup.code, accountExists: usersCount() > 0, https: !!tls,
}), 400).unref();
startSettings();
startConnectors();
startProbes();
startFeeds();
startNotify();
startGeo();
startSigma();
startArchive();
startSeal();
startPrivacy();
startMsp();
startNis2();
registerUpdateRoutes();
startUpdates();
startSyslog();
if (!existsSync(join(config.distDir, 'index.html'))) console.log('  ⚠ Console non compilée : lancez « npm run build ».');
if (!config.publicUrl) console.log('  ℹ SYGNX_PUBLIC_URL non défini : les commandes d\'installation utiliseront l\'adresse du navigateur.');
if (!tls && !config.trustProxy) console.log('  ℹ HTTP sans TLS : placez un proxy HTTPS devant (deploy/), importez un certificat dans la console (Paramètres › Domaine & HTTPS) ou fournissez SYGNX_TLS_CERT / SYGNX_TLS_KEY.');

for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => { servers.forEach(x => x.close()); process.exit(0); });
