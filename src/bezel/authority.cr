require "acme"
require "./config"
require "./domain"
require "./error"
require "./journal"
require "./messages"
require "./solver"
require "./store"
require "./vault"
require "./version"

module Bezel
  # Un compte auprès d'une autorité : inscription, puis émissions.
  #
  # Les coupures du réseau et les erreurs 5xx passagères sont reprises, un
  # nombre limité de fois. Une erreur de la bibliothèque sort d'ici en
  # `AcmeError`.
  class Authority
    # Attentes avant chaque nouvel essai.
    DELAYS = {2.seconds, 5.seconds, 15.seconds, 30.seconds}

    # Un délai plus long demandé par l'autorité n'est pas attendu : il est noté
    # et respecté par l'exécution suivante.
    private MAX_DELAY = 1.minute

    # Échecs du transport qui peuvent passer tout seuls.
    private TRANSIENT = {"connectionFailed", "connectionTimeout", "invalidHttpResponse"}

    # Vrai si la dernière émission a créé une commande chez l'autorité : un
    # échec compte alors dans ses limites de débit. À remettre à faux avant.
    property? ordered = false

    @client : Acme::Client? = nil
    # Vrai dès que l'autorité a répondu.
    @reached = false

    def initialize(@account : Config::Account, @store : Store, @vault : Vault, @journal : Journal,
                   @transport : Acme::HttpTransport? = nil, @pause : Time::Span -> = ->(delay : Time::Span) { sleep delay })
    end

    # Vrai si le compte est enregistré auprès de l'autorité configurée.
    def self.registered?(account : Config::Account, store : Store) : Bool
      record = store.account(account.name)
      !record.nil? && record.directory_url == account.directory && !store.account_key(account.name).nil?
    end

    # Inscrit le compte s'il ne l'est pas. Rend faux s'il l'était déjà.
    def register : Bool
      translate do
        return false if Authority.registered?(@account, @store)
        enroll
        true
      end
    end

    # Commande un certificat, fait valider ses domaines et rend sa chaîne, avec
    # les erreurs du nettoyage (voir `Solver#solve`).
    def obtain(certificate : Config::Certificate, key : Acme::Crypto::Key,
               solver : Solver) : {Acme::Crypto::CertificateChain, Array(Error)}
      translate do
        order = create_order(certificate.domains)
        @ordered = true
        failures = validate(certificate, order, solver)
        # Après une coupure, `finalize_order` reprend où elle en était.
        order = attempt { client.finalize_order(order, key) }
        {attempt { client.certificate_chain(order, key) }, failures}
      end
    end

    private def client : Acme::Client
      @client ||= resume || enroll
    end

    # Client du compte déjà enregistré, sans requête.
    private def resume : Acme::Client?
      return unless Authority.registered?(@account, @store)
      pem = @store.account_key(@account.name) || return
      record = @store.account(@account.name) || return
      build(Acme::Crypto::Key.from_pem(pem), record.account_url)
    end

    # Retrouve le compte de la clé, ou le crée. Quand l'URL du répertoire a
    # changé, la clé est gardée : le compte est retrouvé si c'est la même
    # autorité, créé sinon.
    private def enroll : Acme::Client
      @store.lock do
        pem = @store.account_key(@account.name)
        key = pem ? Acme::Crypto::Key.from_pem(pem) : Acme::Crypto::Key.generate
        # Avant la requête : une panne ne doit pas laisser un compte sans clé.
        @store.save_account_key(@account.name, key.to_pem) unless pem
        client = build(key)
        meta = attempt { client.directory }.meta
        found = attempt { client.find_account } if pem
        account = found || create_account(client, meta)
        unless account.valid?
          raise Error.new("authority.account_unusable", account: @account.name, status: account.status.inspect_unquoted)
        end
        @store.save_account(@account.name,
          Store::AccountRecord.new(@account.directory, account.url, @account.contacts))
        if found
          @journal.info("journal.account_found", account: @account.name, url: account.url)
        else
          @journal.info("journal.account_created", account: @account.name, url: account.url)
        end
        @client = client
      end
    end

    private def create_account(client : Acme::Client, meta : Acme::Client::Directory::Meta) : Acme::Client::Account
      external = @account.eab.try do |eab|
        Acme::Client::ExternalAccount.new(@vault.fetch(eab.kid_env), @vault.fetch(eab.hmac_key_env))
      end
      if external.nil? && meta.external_account_required?
        raise Error.new("authority.eab_missing", account: @account.name)
      end
      attempt do
        client.create_account(contacts: @account.contacts, terms_agreed: @account.accept_terms,
          external_account: external)
      end
    end

    private def build(key : Acme::Crypto::Key, account_url : String? = nil) : Acme::Client
      transport = @transport ||= Acme::DefaultHttpTransport.new(ca_file: @account.ca_file)
      Acme::Client.new(@account.directory, key, transport, account_url: account_url,
        user_agent: "bezel/#{VERSION}", language: Messages.language)
    end

    private def create_order(domains : Array(String)) : Acme::Client::Order
      attempt { client.create_order(domains) }
    rescue ex : Acme::ProblemError
      raise ex unless ex.code == "accountDoesNotExist"
      # L'autorité a oublié le compte : il est recréé avec la même clé.
      enroll
      attempt { client.create_order(domains) }
    end

    private def validate(certificate : Config::Certificate, order : Acme::Client::Order, solver : Solver) : Array(Error)
      # Une par une : une coupure ne fait pas tout relire.
      authorizations = order.authorization_urls.map { |url| attempt { client.authorization(url) } }.reject(&.valid?)
      # Rien à prouver : aucun service n'est arrêté, aucun script lancé.
      return [] of Error if authorizations.empty?

      type = certificate.solver.dns? ? "dns-01" : "http-01"
      expected = certificate.domains.map { |domain| Domain.base(domain) }
      pending = authorizations.map do |authorization|
        # Lève l'erreur qui convient pour une autorisation révoquée ou expirée.
        attempt { client.wait_authorization(authorization) } unless authorization.pending?
        # Le domaine devient un paramètre de script et un nom DNS.
        unless expected.includes?(authorization.domain.downcase)
          raise Error.new("authority.unexpected_domain", domain: authorization.domain.inspect_unquoted)
        end
        {authorization, authorization.challenge(type)}
      end
      challenges = pending.map do |authorization, challenge|
        Solver::Challenge.new(authorization.domain.downcase, challenge.token.to_s, client.key_authorization(challenge))
      end
      solver.solve(challenges) do
        pending.each { |authorization, challenge| respond(authorization, challenge) }
        wait(pending.map(&.first))
      end
    end

    private def respond(authorization : Acme::Client::Authorization, challenge : Acme::Client::Challenge) : Nil
      attempt do |again|
        # La réponse perdue était peut-être celle d'une requête acceptée.
        if again
          current = client.authorization(authorization.url)
          next unless current.pending? && current.challenge(challenge.type).status == "pending"
        end
        client.respond(challenge)
      end
    end

    # Attend toutes les autorisations, pour signaler tous les domaines refusés
    # en une fois. Lève la dernière erreur.
    private def wait(authorizations : Array(Acme::Client::Authorization)) : Nil
      errors = authorizations.compact_map do |authorization|
        attempt { client.wait_authorization(authorization) }
        nil
      rescue ex : Acme::AuthorizationFailed
        ex
      end
      return unless last = errors.pop?
      errors.each { |error| @journal.error(AcmeError.from(error)) }
      raise last
    end

    # Exécute le bloc, de nouveau après une panne passagère. Il reçoit vrai à
    # partir du deuxième essai, et doit pouvoir être répété.
    private def attempt(& : Bool -> T) : T forall T
      tries = 0
      loop do
        result = yield tries > 0
        @reached = true
        return result
      rescue ex : Acme::Error
        delay = DELAYS[tries]?
        raise ex unless delay && transient?(ex)
        requested = ex.as?(Acme::ProblemError).try(&.retry_after) || Time::Span.zero
        raise ex if requested > MAX_DELAY
        tries += 1
        @pause.call({delay, requested}.max)
      end
    end

    # Un échec TLS au premier contact vient d'un certificat refusé : insister
    # n'y change rien. Plus tard, c'est une coupure.
    private def transient?(error : Acme::Error) : Bool
      return error.status >= 500 if error.is_a?(Acme::ProblemError)
      error.code.in?(TRANSIENT) || (@reached && error.code == "tlsFailure")
    end

    private def translate(&)
      yield
    rescue ex : Acme::Error
      raise AcmeError.from(ex)
    end
  end
end
