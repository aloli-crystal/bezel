require "../config"
require "../provider"
require "./dns01"

module Bezel::Solvers
  # DNS-01 par un fournisseur intégré.
  #
  # Seules les zones de la configuration sont modifiées. Les autres valeurs
  # du même nom restent en place.
  class DnsProvider < Dns01
    @dns : Provider::Dns

    def initialize(@settings : Config::Dns, @provider : Provider::Base, aliases = {} of String => String)
      @dns = @provider.as?(Provider::Dns) || raise ProviderError.new("provider.without_dns", provider: @provider.name)
      super(@settings.propagation_seconds.seconds, aliases)
    end

    def present(domain : String, token : String, key_authorization : String) : Nil
      change(domain, key_authorization) { |zone, name, value| @dns.add_value!(zone, name, "TXT", value) }
    end

    def cleanup(domain : String, token : String, key_authorization : String) : Nil
      change(domain, key_authorization) { |zone, name, value| @dns.remove_value!(zone, name, "TXT", value) }
    end

    # Un identifiant absent se découvre avant d'avoir écrit quoi que ce soit.
    protected def prepare : Nil
      @provider.check_credentials
    end

    private def change(domain : String, key_authorization : String, & : String, String, String ->) : Nil
      target = target(domain)
      zone = @settings.zone_for(target) ||
             raise SolverError.new("solver.outside_zones", domain: target, solver: @settings.name)
      name = "#{PREFIX}.#{target}".rchop(".#{zone}")
      value = DnsEntry.quote(Dns01.txt_value(key_authorization))
      @provider.guard do
        yield zone, name, value
        @dns.refresh_zone!(zone)
      end
    rescue ex : Error
      raise ex
    rescue ex
      # Réseau, réponse inattendue : le texte peut citer la requête.
      raise @provider.failure("#{ex.class}: #{ex.message}")
    end
  end
end
