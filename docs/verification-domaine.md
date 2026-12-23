# Tester l'exposition externe : prouver la propriété d'un domaine

Sygnx n'analyse que les domaines dont vous apportez la preuve de propriété. Cela évite de scanner le site de quelqu'un
d'autre. La preuve la plus simple est un **enregistrement DNS TXT**. Elle ne demande **aucun certificat** et aucun
site web.

## Ce qu'il faut

- Un domaine dont vous gérez la zone DNS (espace client OVHcloud, Gandi, Cloudflare, Ionos, etc.).
- Un compte Sygnx **Administrateur** ou **Analyste sécurité**.
- Un serveur Sygnx qui peut faire des requêtes DNS vers Internet (c'est le cas par défaut).

## Pas à pas

1. Dans Sygnx, ouvrez **Exposition externe**, saisissez le domaine (par exemple `exemple.fr`), puis cliquez sur
   **Ajouter**. Sygnx affiche une valeur unique de la forme `sygnx-verification=3f9c…`.
2. Chez votre hébergeur DNS, ajoutez un enregistrement dans la zone du domaine :

   | Champ | Valeur |
   |---|---|
   | Sous-domaine / nom / hôte | `_sygnx-challenge` |
   | Type | `TXT` |
   | Valeur | `sygnx-verification=…` (copiée depuis Sygnx) |
   | TTL | 300, ou la valeur par défaut |

   La plupart des hébergeurs ajoutent le domaine tout seul. Saisissez seulement `_sygnx-challenge`, sinon le nom
   devient `_sygnx-challenge.exemple.fr.exemple.fr`.
3. Après quelques minutes, contrôlez depuis un terminal :

   ```
   nslookup -type=TXT _sygnx-challenge.exemple.fr
   # ou
   dig +short TXT _sygnx-challenge.exemple.fr
   ```

   La valeur copiée doit apparaître. Si ce n'est pas le cas, attendez la propagation (jusqu'à 1 h chez certains
   hébergeurs) et vérifiez que le nom n'est pas doublé.
4. Dans Sygnx, cochez l'attestation (vous êtes responsable du domaine ou vous avez l'autorisation écrite du
   propriétaire), puis cliquez sur **Vérifier**. Le domaine passe à « vérifié ». L'attestation et votre identité sont
   inscrites dans le journal d'audit.
5. Lancez l'analyse. Elle produit une note de A à F (hôtes exposés, ports, certificats, messagerie SPF/DKIM/DMARC).

## Autre méthode : fichier sur le site web

Publiez la même valeur dans `https://exemple.fr/.well-known/sygnx-verification.txt`. Sygnx lit ce fichier en
**HTTPS, sans suivre de redirection**. Le site doit donc avoir un certificat valide. Sans site HTTPS, utilisez la
méthode DNS.

## En cas d'échec

| Message | Cause probable |
|---|---|
| « Preuve introuvable » | Enregistrement pas encore propagé, nom doublé ou valeur incomplète (le préfixe `sygnx-verification=` fait partie de la valeur). |
| « Trop de tentatives » | Plus de 10 essais en une minute : attendez une minute. |
| « Droits insuffisants » | Votre rôle ne permet pas de gérer l'exposition externe : il faut être Administrateur ou Analyste sécurité. |

## Retirer le domaine

Dans **Exposition externe**, retirez le domaine, puis supprimez l'enregistrement `_sygnx-challenge` chez votre
hébergeur. L'historique des analyses reste dans le journal.
