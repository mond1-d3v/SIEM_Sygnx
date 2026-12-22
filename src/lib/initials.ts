// Monogramme d'une organisation (« Groupe Horizon SAS » → « GH ») : en-tête des documents HTML et PDF.
// Module sans dépendance, partagé par report.ts et pdf.ts (ce dernier reste ainsi testable seul).
export const initials = (s: string) => (s.split(/\s+/).filter(w => /^[A-Za-zÀ-ÿ]/.test(w) && !/^(de|du|des|la|le|les|et|sas|sa|sarl|eurl)$/i.test(w)).map(w => w[0]).join('').slice(0, 3) || 'SX').toUpperCase();
