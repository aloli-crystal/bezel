require "../config"
require "../provider"
require "./dns01"

module Bezel::Solvers
  # DNS-01 par un fournisseur intégré.
  #
  # Seules les zones de la configuration sont modifiées. Les autres valeurs
  # du même nom restent en place.
  class DnsProvider < Dns01
    # Temps laissé à chaque opération. Un fournisseur muet ne doit bloquer ni
    # Bezel, ni son arrêt.
    TIMEOUT = 2.minutes

    @dns : Provider::Dns

    def initialize(@settings : Config::Dns, @provider : Provider::Base, aliases = {} of String => String,
                   @timeout : Time::Span = TIMEOUT)
      @dns = @provider.as?(Provider::Dns) || raise ProviderError.new("provider.without_dns", provider: @provider.name)
      super(@settings.propagation_seconds.seconds, aliases)
    end

    def present(domain : String, token : String, key_authorization : String) : Nil
      zone, name, value = record(domain, key_authorization)
      remove = -> { publish(zone) { @dns.remove_value!(zone, name, "TXT", value) } }
      bounded(domain, late: remove) { publish(zone) { @dns.add_value!(zone, name, "TXT", value) } }
    end

    def cleanup(domain : String, token : String, key_authorization : String) : Nil
      zone, name, value = record(domain, key_authorization)
      bounded(domain) { publish(zone) { @dns.remove_value!(zone, name, "TXT", value) } }
    end

    # Un identifiant absent se découvre avant d'avoir écrit quoi que ce soit.
    protected def prepare : Nil
      @provider.check_credentials
    end

    # Zone, nom relatif et valeur du TXT.
    private def record(domain : String, key_authorization : String) : {String, String, String}
      target = target(domain)
      zone = @settings.zone_for(target) ||
             raise SolverError.new("solver.outside_zones", domain: target, solver: @settings.name)
      {zone, "#{PREFIX}.#{target}".rchop(".#{zone}"), DnsEntry.quote(Dns01.txt_value(key_authorization))}
    end

    private def publish(zone : String, &) : Nil
      @provider.guard do
        yield
        @dns.refresh_zone!(zone)
      end
    rescue ex : Error
      raise ex
    rescue ex
      # Réseau, réponse inattendue : le texte peut citer la requête, seul celui
      # du système est repris.
      detail = ex.is_a?(SystemError) ? ex.os_error.try(&.message) : nil
      raise @provider.failure([ex.class.to_s, detail].compact.join(": "))
    end

    # Exécute l'opération, au plus *timeout*. Crystal ne sait pas l'interrompre :
    # si elle aboutit tout de même plus tard, *late* défait son effet.
    private def bounded(domain : String, late : (-> Nil)? = nil, &operation : -> Nil) : Nil
      done = Channel(Exception?).new(1)
      expired = false
      spawn do
        failure = begin
          operation.call
          nil
        rescue ex
          ex
        end
        done.send(failure)
        begin
          late.call if late && expired && failure.nil?
        rescue
          # Le délai dépassé a déjà été signalé.
        end
      end
      select
      when failure = done.receive
        raise failure if failure
      when timeout(@timeout)
        expired = true
        raise SolverError.new("solver.provider_timeout", provider: @provider.name, domain: domain,
          seconds: @timeout.total_seconds.to_i)
      end
    end
  end
end
