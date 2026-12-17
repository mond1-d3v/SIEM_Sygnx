// Scripts d'agents servis aux machines (lecture seule, aucun secret dedans) et leur empreinte SHA-256,
// affichée dans la console à côté des commandes d'installation pour vérifier le script avant de l'exécuter.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { config } from './config.ts';
import { sha256 } from './security.ts';

export const AGENT_FILES: Record<string, string> = {
  '/agent/install.sh': 'linux/sygnx-agent.sh', '/agent/sygnx-agent.sh': 'linux/sygnx-agent.sh',
  '/agent/install.ps1': 'windows/sygnx-agent.ps1', '/agent/sygnx-agent.ps1': 'windows/sygnx-agent.ps1',
};

/** Texte exact servi : sans BOM, fins de ligne LF pour bash et CRLF pour PowerShell, quel que soit l'OS du serveur. */
export function agentScript(file: string): string | null {
  let text: string;
  try { text = readFileSync(join(config.agentDir, file), 'utf8'); } catch { return null; }
  text = text.replace(/^﻿/, '');
  return file.endsWith('.sh') ? text.replace(/\r\n/g, '\n') : text.replace(/\r?\n/g, '\r\n');
}

/** Empreintes des scripts tels qu'ils sont servis (null si le fichier est absent). */
export function agentHashes(): { linux: string | null; windows: string | null } {
  const h = (f: string) => { const t = agentScript(f); return t === null ? null : sha256(t); };
  return { linux: h('linux/sygnx-agent.sh'), windows: h('windows/sygnx-agent.ps1') };
}
