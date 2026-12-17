// Pilotes des connecteurs : chaque pilote décrit ses champs de configuration, la façon de l'activer chez l'éditeur,
// et implémente soit une collecte par API (pull), soit la lecture de webhooks entrants (push), soit la création
// de tickets / d'incidents (action). Les appels suivent la documentation publique de chaque éditeur.
// Aucune dépendance : HTTP(S) de Node, signatures (SigV4 AWS, JWT Google, signature HTTP Oracle) avec node:crypto.
export * from './common.ts';
import { okta, m365, bitwarden, auth0, keycloak, jumpcloud } from './identity.ts';
import { defender, crowdstrike, sentinelone } from './edr.ts';
import { azure, aws, gcp, digitalocean, oracle, scaleway, cloudflare } from './cloud.ts';
import { github, gitlab } from './devops.ts';
import { proxmox, nutanix, tenable, qualys } from './infra.ts';
import { PUSH } from './push.ts';
import { ACTIONS } from './actions.ts';
import { OTHER } from './other.ts';
import type { Driver } from './common.ts';

export const DRIVERS: Record<string, Driver> = Object.fromEntries(
  [okta, m365, defender, azure, github, gitlab, cloudflare, crowdstrike, sentinelone, bitwarden, auth0, keycloak, jumpcloud, aws, gcp, proxmox, nutanix, tenable, qualys, digitalocean, oracle, scaleway, ...PUSH, ...ACTIONS, ...OTHER].map(d => [d.id, d]));
