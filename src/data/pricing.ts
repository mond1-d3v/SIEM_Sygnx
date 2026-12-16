// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Tarifs publics (affichés dans Paramètres > Abonnement et sur la page Confiance).
export interface Plan { name: string; price: string; per: string; desc: string; features: string[]; featured?: boolean }
export const plans: Plan[] = [
  { name: 'Gratuit', price: '0 €', per: 'pour toujours', desc: 'Jusqu’à 10 agents, sans carte bancaire', features: ['Supervision et score de sécurité', 'Diagnostic d’exposition de 1 domaine', 'Rétention 7 jours', 'Journal d’activité infalsifiable', 'Support communautaire'] },
  { name: 'Essentiel', price: '49 €', per: '/ mois', desc: 'PME jusqu’à 25 machines', features: ['Supervision temps réel', 'Rétention 90 jours', 'Scans hebdomadaires', 'Correctifs en un clic', 'Support par e-mail'] },
  { name: 'Pro', price: '199 €', per: '/ mois', desc: 'Jusqu’à 150 machines', features: ['Tout Essentiel', 'Rétention 1 an', 'Scans illimités & pentest automatisé', 'Connecteurs cloud (AWS, Azure, GCP)', 'Rapports ISO 27001 et NIS 2'], featured: true },
  { name: 'Entreprise', price: 'Sur devis', per: '', desc: 'Parc illimité, multi-sites', features: ['Tout Pro', 'Rétention 3 ans & archivage froid', 'Pentest mené par un expert', 'SOC managé 24/7 en option', 'SSO SAML, SLA 99,9 %, hébergement dédié'] },
];
