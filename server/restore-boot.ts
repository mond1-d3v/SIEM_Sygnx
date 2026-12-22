// Premier import de main.ts : applique une restauration en attente avant que la base ne soit ouverte.
import { applyPendingRestore } from './restore-apply.ts';

applyPendingRestore();
