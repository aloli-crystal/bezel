require "./bezel/authority"
require "./bezel/challenge_alias"
require "./bezel/config"
require "./bezel/dns_entry"
require "./bezel/domain"
require "./bezel/error"
require "./bezel/inventory"
require "./bezel/journal"
require "./bezel/messages"
require "./bezel/provider"
require "./bezel/renewal"
require "./bezel/resolver"
require "./bezel/runner"
require "./bezel/situation"
require "./bezel/solver"
require "./bezel/solvers"
require "./bezel/store"
require "./bezel/teardown"
require "./bezel/vault"
require "./bezel/version"

# Client ACME en ligne de commande pour FreeBSD, destiné à remplacer
# `acme.sh`.
#
# Les interfaces figées entre lots sont décrites dans
# `docs/contrats.adoc`.
module Bezel
end
