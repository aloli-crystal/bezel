require "./config"
require "./provider"
require "./solver"
require "./solvers/*"
require "./vault"

module Bezel
  # Implémentations de `Solver`, une par type de solveur.
  module Solvers
    # Solveur d'un certificat, réglé selon la configuration. Le coffre n'est
    # pas ouvert ici, mais au début de `Solver#solve`.
    #
    # Un solveur sert à une seule émission.
    def self.build(certificate : Config::Certificate, vault : Vault) : Solver
      case settings = certificate.solver
      when Config::Webroot    then Webroot.new(settings)
      when Config::Standalone then Standalone.new(settings)
      when Config::DnsHook    then DnsHook.new(settings, vault, certificate.challenge_aliases)
      when Config::Dns
        DnsProvider.new(settings, Provider.build(settings.provider, vault), certificate.challenge_aliases)
      else
        raise "BUG: #{settings.class}"
      end
    end
  end
end
