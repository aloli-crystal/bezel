require "./authority"
require "./challenge_alias"
require "./journal"
require "./runner"
require "./situation"
require "./solvers"
require "./teardown"

module Bezel
  # Émission, renouvellement et déploiement des certificats.
  #
  # Chaque certificat est traité sous le verrou du `Store`, et un échec
  # n'empêche pas les suivants.
  class Renewal
    # Résultat d'une commande, du moins au plus grave.
    enum Outcome
      Unchanged
      Done
      Failed
    end

    # Attente d'une autre exécution de Bezel.
    LOCK_WAIT = 1.minute

    # Temps laissé à chaque commande de la configuration.
    HOOK_TIMEOUT = 10.minutes

    # Délai après un premier échec, doublé à chaque nouvel échec. Let's Encrypt
    # refuse un nom après cinq validations en échec dans l'heure.
    private FIRST_DELAY = 1.hour
    # Moins d'un jour : une tâche quotidienne essaie encore chaque jour.
    private MAX_DELAY = 12.hours
    # Délai le plus long accepté de l'autorité.
    private MAX_IMPOSED_DELAY = 7.days

    @authorities = {} of String => Authority

    # *explicit* : l'utilisateur a nommé les certificats, un échec récent ne le
    # retient pas. *force* : demande un certificat même s'il est valide.
    def initialize(@store : Store, @vault : Vault, @journal : Journal, @explicit : Bool = false,
                   @force : Bool = false, @lock_wait : Time::Span = LOCK_WAIT,
                   &@authority : Config::Account -> Authority)
    end

    def self.new(store : Store, vault : Vault, journal : Journal, explicit : Bool = false, force : Bool = false) : self
      new(store, vault, journal, explicit, force) do |account|
        Authority.new(account, store, vault, journal)
      end
    end

    # Décrit ce que ferait `run`, sans rien écrire, sans contacter l'autorité
    # et sans lancer de commande.
    def preview(certificates : Array(Config::Certificate)) : Outcome
      each(certificates) { |certificate| describe(Situation.new(certificate, @store)) }
    end

    def run(certificates : Array(Config::Certificate)) : Outcome
      each(certificates) do |certificate|
        @store.lock(@lock_wait) { process(certificate) }
      end
    end

    # Vrai s'il y a quelque chose à faire. Un état illisible en fait partie :
    # `run` le signalera.
    def work?(certificates : Array(Config::Certificate)) : Bool
      certificates.any? do |certificate|
        situation = Situation.new(certificate, @store)
        @force || situation.kind.issue? || situation.undeployed?
      rescue Error | IO::Error
        true
      end
    end

    private def each(certificates : Array(Config::Certificate), & : Config::Certificate -> Outcome) : Outcome
      outcome = Outcome::Unchanged
      certificates.each do |certificate|
        result = begin
          yield certificate
        rescue ex
          error = Renewal.wrap(ex)
          @journal.error(error, certificate.name)
          # L'autre exécution tient encore le verrou : inutile d'attendre pour
          # chaque certificat.
          return Outcome::Failed if error.key == "store.locked"
          Outcome::Failed
        end
        outcome = {outcome, result}.max
      end
      outcome
    end

    # Erreur à afficher pour une exception quelconque. Le texte d'une erreur
    # imprévue n'est pas repris : il peut contenir une donnée sensible.
    def self.wrap(ex : Exception) : Error
      case ex
      when Error       then ex
      when Acme::Error then AcmeError.from(ex)
      when File::Error then Error.new("cli.system_error", path: ex.file, reason: ex.os_error.try(&.message))
      else                  Error.new("cli.unexpected", reason: ex.class)
      end
    end

    private def process(certificate : Config::Certificate) : Outcome
      situation = Situation.new(certificate, @store)
      outcome = Outcome::Unchanged
      if @force || situation.kind.issue?
        outcome = issue(situation)
        situation = Situation.new(certificate, @store)
      end
      # Aussi après un échec : le certificat en place attend peut-être encore.
      if situation.undeployed? && (current = situation.current)
        outcome = {outcome, deploy(certificate, current)}.max
      elsif outcome.unchanged?
        unchanged(situation)
      end
      outcome
    end

    private def unchanged(situation : Situation) : Nil
      return unless record = situation.current.try(&.record)
      @journal.info("journal.unchanged", name: situation.certificate.name,
        date: date(record.not_after), days: Situation.days_left(record))
    end

    private def issue(situation : Situation) : Outcome
      certificate = situation.certificate
      if !@force && (date = situation.postponed_until(@explicit))
        @journal.error(postponed(date), certificate.name)
        return Outcome::Failed
      end
      @journal.info("journal.issuing", name: certificate.name, domains: certificate.domains.join(", "))
      authority = @authorities[certificate.account.name] ||= @authority.call(certificate.account)
      authority.ordered = false
      failures = begin
        check_aliases(certificate)
        {certificate.pre_hook, certificate.post_hook}.each { |command| Runner.check(command) if command }
        with_hooks(certificate) { obtain(certificate, authority) }
      rescue ex
        error = Renewal.wrap(ex)
        record_failure(situation, error, authority.ordered?)
        @journal.error(error, certificate.name)
        return Outcome::Failed
      end
      failures.empty? ? Outcome::Done : Outcome::Failed
    end

    private def check_aliases(certificate : Config::Certificate) : Nil
      ChallengeAlias.check(certificate).each do |name|
        @journal.info("journal.alias_unverified", name: name)
      end
    end

    private def postponed(date : Time) : Error
      Error.new("renewal.postponed", date: date.to_utc.to_s("%Y-%m-%d %H:%M UTC"))
    end

    # Demande le certificat et l'enregistre. Rend les erreurs qui ne l'ont pas
    # fait perdre, déjà affichées.
    private def obtain(certificate : Config::Certificate, authority : Authority) : Array(Error)
      solver = Solvers.build(certificate, @vault)
      solver.report = ->(error : Error) { @journal.error(error, certificate.name) }
      solver.warn = ->(warning : Error) { @journal.warn(warning, certificate.name) }
      # Un identifiant absent se découvre avant de contacter l'autorité.
      solver.preflight
      key = Acme::Crypto::Key.generate
      chain, failures = authority.obtain(certificate, key, solver)
      leaf = chain.leaf
      @store.save_certificate(
        Store::CertificateRecord.new(certificate.domains, certificate.account.name, certificate.account.directory,
          leaf.not_before, leaf.not_after, certificate.key_type),
        chain.to_pem, key.to_pem)
      # L'échec est effacé ; `deployed` désigne encore l'ancienne génération.
      @store.save_status(certificate.name, Store::Status.new(@store.status(certificate.name).deployed))
      @journal.info("journal.issued", name: certificate.name, date: date(leaf.not_after))
      failures
    end

    # Encadre le bloc par `pre_hook` et `post_hook`. `post_hook` est lancé dès
    # que `pre_hook` a été essayé, même après un échec ou un signal.
    private def with_hooks(certificate : Config::Certificate, & : -> Array(Error)) : Array(Error)
      env = environment(certificate)
      errors = [] of Error
      step = Mutex.new
      finish = -> do
        step.synchronize do
          if command = certificate.post_hook
            Runner.run(command, env, HOOK_TIMEOUT)
          end
        rescue ex
          error = Renewal.wrap(ex)
          errors << error
          @journal.error(error, certificate.name)
        end
        nil
      end
      failures = Teardown.ensure(finish) do
        step.synchronize do
          certificate.pre_hook.try { |command| Runner.run(command, env, HOOK_TIMEOUT) }
        end
        yield
      end
      failures + errors
    end

    # Lance `deploy_hook` puis `reload`. Le succès n'est noté qu'à la fin :
    # sinon, l'exécution suivante recommence tout.
    private def deploy(certificate : Config::Certificate, current : Store::Certificate) : Outcome
      env = environment(certificate).merge({
        "BEZEL_FULLCHAIN" => current.fullchain_path,
        "BEZEL_PRIVKEY"   => current.privkey_path,
      })
      begin
        {certificate.deploy_hook, certificate.reload}.each do |command|
          Runner.run(command, env, HOOK_TIMEOUT) if command
        end
      rescue ex : CommandError
        @journal.error(ex, certificate.name)
        raise DeployError.new("renewal.undeployed")
      end
      @store.save_status(certificate.name, Store::Status.new(current.id, @store.status(certificate.name).failure))
      @journal.info("journal.deployed", name: certificate.name)
      Outcome::Done
    end

    private def environment(certificate : Config::Certificate) : Hash(String, String)
      {"BEZEL_CERTIFICATE" => certificate.name, "BEZEL_DOMAINS" => certificate.domains.join(' ')}
    end

    # Note l'échec et la date du prochain essai automatique. Un échec avant
    # toute commande (réseau, coffre, script) ne coûte rien chez l'autorité :
    # il ne retarde rien, sauf si elle a demandé un délai.
    private def record_failure(situation : Situation, error : Error, ordered : Bool) : Nil
      certificate = situation.certificate
      now = Time.utc
      count = (situation.failure.try(&.count) || 0) + 1
      imposed = error.as?(AcmeError).try(&.retry_after)
      delay = if imposed
                {imposed, MAX_IMPOSED_DELAY}.min
              elsif ordered || error.key == "acme.rateLimited"
                {FIRST_DELAY * (1 << {count - 1, 10}.min), MAX_DELAY}.min
              end
      failure = Store::Failure.new(now, error.key, error.params, count, delay.try { |span| now + span },
        !imposed.nil?, certificate.domains, certificate.account.directory)
      @store.save_status(certificate.name, Store::Status.new(situation.status.deployed, failure))
    rescue ex : Error | IO::Error
      # L'erreur d'origine compte davantage : elle doit être affichée.
      @journal.error(Renewal.wrap(ex), situation.certificate.name)
    end

    private def describe(situation : Situation) : Outcome
      certificate = situation.certificate
      name = certificate.name
      if @force || situation.kind.issue?
        if !@force && (date = situation.postponed_until(@explicit))
          raise postponed(date)
        end
        @journal.info("preview.issue", name: name, reason: reason(situation))
        describe_request(certificate)
        check_aliases(certificate)
        check_credentials(certificate)
        return check_commands(certificate)
      end
      if situation.undeployed?
        @journal.info("preview.deploy", name: name)
        command("deploy_hook", certificate.deploy_hook)
        command("reload", certificate.reload)
        return check_commands(certificate)
      end
      unchanged(situation)
      Outcome::Unchanged
    end

    # Signale dès la simulation un identifiant absent du coffre. Aucune API
    # n'est appelée.
    private def check_credentials(certificate : Config::Certificate) : Nil
      solver = certificate.solver
      Provider.build(solver.provider, @vault).check_credentials if solver.is_a?(Config::Dns)
    end

    # Signale dès la simulation les programmes que Bezel refusera de lancer.
    private def check_commands(certificate : Config::Certificate) : Outcome
      commands = [certificate.pre_hook, certificate.post_hook, certificate.deploy_hook, certificate.reload]
      case solver = certificate.solver
      when Config::Standalone then commands << solver.stop_command << solver.start_command
      when Config::DnsHook    then commands << solver.present_command << solver.cleanup_command
      end
      commands.compact.uniq!(&.first).reduce(Outcome::Done) do |outcome, command|
        Runner.check(command)
        outcome
      rescue ex : CommandError
        @journal.error(ex, certificate.name)
        Outcome::Failed
      end
    end

    private def describe_request(certificate : Config::Certificate) : Nil
      account = certificate.account
      @journal.info("preview.domains", domains: certificate.domains.join(", "))
      @journal.info("preview.account", account: account.name, directory: account.directory)
      unless Authority.registered?(account, @store)
        @journal.info("preview.new_account", account: account.name)
        @journal.info("preview.terms", account: account.name) unless account.accept_terms
      end
      @journal.info("preview.solver", solver: certificate.solver.name)
      certificate.challenge_aliases.each do |domain, target|
        @journal.info("preview.alias", domain: domain, target: target)
      end
      command("pre_hook", certificate.pre_hook)
      case solver = certificate.solver
      when Config::Standalone
        command("stop_command", solver.stop_command)
        command("start_command", solver.start_command)
      when Config::DnsHook
        command("present_command", solver.present_command)
        command("cleanup_command", solver.cleanup_command)
      end
      command("post_hook", certificate.post_hook)
      command("deploy_hook", certificate.deploy_hook)
      command("reload", certificate.reload)
    end

    private def command(setting : String, command : Config::Command?) : Nil
      return unless command
      @journal.info("preview.command", setting: setting, command: Process.quote(command))
    end

    private def reason(situation : Situation) : String
      case situation.kind
      in .absent?  then Messages.t("reason.absent")
      in .changed? then Messages.t("reason.changed")
      in .expired? then Messages.t("reason.expired")
      in .due?     then Messages.t("reason.due")
      in .valid?   then Messages.t("reason.forced")
      end
    end

    private def date(time : Time) : String
      time.to_utc.to_s("%Y-%m-%d")
    end
  end
end
