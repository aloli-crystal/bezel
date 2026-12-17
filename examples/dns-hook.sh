#!/bin/sh
#
# Exemple de script pour un solveur de type dns-hook : mise à jour dynamique
# (RFC 2136) d'un serveur DNS que vous administrez, avec `nsupdate` (paquet
# bind-tools). Adaptez-le à l'API de votre fournisseur.
#
#   [solvers.script]
#   type = "dns-hook"
#   present_command = ["/usr/local/libexec/bezel/dns-hook.sh"]
#   cleanup_command = ["/usr/local/libexec/bezel/dns-hook.sh"]
#   credentials = ["DNS_TSIG_KEY"]
#
# Bezel donne ces variables d'environnement :
#
#   BEZEL_ACTION         present (publier) ou cleanup (retirer)
#   BEZEL_DOMAIN         domaine à valider, sans « *. »
#   BEZEL_RECORD_NAME    nom complet du TXT, sans point final
#   BEZEL_RECORD_VALUE   valeur du TXT, sans guillemets
#
# puis les variables nommées dans `credentials`, lues dans le coffre. Ici
# DNS_TSIG_KEY = "hmac-sha256:nom-de-la-cle secret-en-base64".
#
# À respecter :
#
#   * publier AJOUTE une valeur, retirer n'en retire qu'UNE : un domaine et
#     son wildcard ont deux valeurs sur le même nom ;
#   * retirer une valeur absente n'est pas une erreur ;
#   * un échec donne un code de sortie différent de 0 ;
#   * un secret ne passe jamais en argument d'un programme : il serait
#     visible avec `ps`.
#
# Bezel n'affiche rien de ce que ce script écrit. Pour le mettre au point,
# lancez-le à la main avec ces variables.

set -eu

SERVER="ns1.example.net"
NSUPDATE="${NSUPDATE:-/usr/local/bin/nsupdate}"

case "$BEZEL_ACTION" in
  present) update="update add $BEZEL_RECORD_NAME. 60 TXT \"$BEZEL_RECORD_VALUE\"" ;;
  cleanup) update="update delete $BEZEL_RECORD_NAME. TXT \"$BEZEL_RECORD_VALUE\"" ;;
  *) exit 2 ;;
esac

# `printf` est interne à sh : la clé n'apparaît dans aucun argument.
printf 'server %s\nkey %s\n%s\nsend\n' "$SERVER" "$DNS_TSIG_KEY" "$update" | "$NSUPDATE"
