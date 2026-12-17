require "../config"
require "../runner"
require "../vault"
require "./dns01"

module Bezel::Solvers
  # DNS-01 par les scripts de l'administrateur. `examples/dns-hook.sh` en est
  # un exemple et décrit ce que le script doit respecter.
  #
  # Le script reçoit ses paramètres deux fois, au choix :
  #
  # * par les variables `BEZEL_ACTION`, `BEZEL_DOMAIN`, `BEZEL_RECORD_NAME`
  #   et `BEZEL_RECORD_VALUE` ;
  # * par deux arguments ajoutés à la commande : le nom de l'enregistrement,
  #   puis sa valeur, qui peut commencer par un tiret.
  #
  # Il reçoit aussi les variables du coffre nommées par `credentials`, et
  # elles seules. Elles ne passent que par l'environnement.
  class DnsHook < Dns01
    # Temps laissé à un script, qui peut attendre son fournisseur.
    TIMEOUT = 10.minutes

    @credentials : Hash(String, String)? = nil

    def initialize(@settings : Config::DnsHook, @vault : Vault, aliases = {} of String => String,
                   @timeout : Time::Span = TIMEOUT)
      super(@settings.propagation_seconds.seconds, aliases)
    end

    def present(domain : String, token : String, key_authorization : String) : Nil
      run("present", @settings.present_command, domain, key_authorization)
    end

    def cleanup(domain : String, token : String, key_authorization : String) : Nil
      run("cleanup", @settings.cleanup_command, domain, key_authorization)
    end

    # Un identifiant absent se découvre avant d'avoir lancé un script.
    protected def prepare : Nil
      Runner.check(@settings.present_command)
      Runner.check(@settings.cleanup_command)
      credentials
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end

    def pretty_print(pp : PrettyPrint) : Nil
      pp.text(to_s)
    end

    private def credentials : Hash(String, String)
      @credentials ||= @vault.fetch_all(@settings.credentials)
    end

    private def run(action : String, command : Array(String), domain : String, key_authorization : String) : Nil
      name = "#{PREFIX}.#{target(domain)}"
      value = Dns01.txt_value(key_authorization)
      env = credentials.merge({
        "BEZEL_ACTION"       => action,
        "BEZEL_DOMAIN"       => domain,
        "BEZEL_RECORD_NAME"  => name,
        "BEZEL_RECORD_VALUE" => value,
      })
      Runner.run(command + [name, value], env, @timeout)
    rescue ex : CommandError
      raise ex unless ex.key == "command.failed"
      raise SolverError.new("solver.hook_failed", action: action, domain: domain,
        program: command.first, status: ex.params["status"])
    end
  end
end
