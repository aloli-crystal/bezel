require "./bezel/config"
require "./bezel/dns_entry"
require "./bezel/domain"
require "./bezel/error"
require "./bezel/messages"
require "./bezel/provider"
require "./bezel/runner"
require "./bezel/solver"
require "./bezel/solvers/dns_provider"
require "./bezel/solvers/standalone"
require "./bezel/solvers/webroot"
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
