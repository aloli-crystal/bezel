require "socket"
require "uri"
require "./config/table"
require "./domain"
require "./error"
require "./resolver"
require "./trust"

module Bezel
  # Configuration de Bezel, lue dans un fichier TOML et validée en entier :
  # un objet `Config` est toujours cohérent. Le schéma est décrit dans
  # `examples/bezel.toml`.
  class Config
    DEFAULT_PATH = "/usr/local/etc/bezel/bezel.toml"

    # Version du schéma que ce code sait lire.
    FORMAT = 1

    # Valeurs admises pour `type` dans une table `[solvers.…]`.
    SOLVER_TYPES = {"webroot", "standalone", "dns-hook", "dns"}

    # Exemple de configuration commenté, affiché par `bezel sample`.
    SAMPLE = {{ read_file("#{__DIR__}/../../examples/bezel.toml") }}

    DEFAULT_RENEW_DAYS          = 30
    DEFAULT_KEY_TYPE            = "ec-256"
    DEFAULT_PROPAGATION_SECONDS = 60

    # Programme et arguments, exécutés sans interpréteur de commandes.
    alias Command = Array(String)

    # Où lire les identifiants. Sans table `[vault]`, un coffre age aux
    # emplacements par défaut. `environment` les prend dans l'environnement
    # de Bezel, seulement si la configuration le demande.
    record Vault,
      file : String = "/usr/local/etc/bezel/credentials.toml.age",
      identity : String = "/usr/local/etc/bezel/identity",
      age : String? = nil,
      environment : Bool = false do
      # Valeurs admises pour `source` dans la table `[vault]`.
      SOURCES = {"age", "environment"}

      def environment? : Bool
        environment
      end
    end

    # Noms des variables qui portent les identifiants EAB.
    record Eab, kid_env : String, hmac_key_env : String

    # Compte auprès d'une autorité. `contacts` contient des URL `mailto:`.
    # `ca_file` est un fichier PEM de racines à accepter en plus de celles du
    # système, pour joindre une autorité privée.
    record Account,
      name : String,
      directory : String,
      contacts : Array(String),
      accept_terms : Bool,
      eab : Eab?,
      ca_file : String? = nil

    # Réglages d'un solveur, un type par méthode de validation.
    abstract struct SolverSettings
      getter name : String

      def initialize(@name : String)
      end

      # Serveur DNS qui vérifie les alias, à la place de ceux du système.
      def resolver : Socket::IPAddress?
      end

      # Vrai si le solveur répond au défi DNS-01, seul à valider un wildcard.
      def dns? : Bool
        false
      end
    end

    # HTTP-01 : fichiers déposés sous la racine d'un serveur web.
    struct Webroot < SolverSettings
      getter webroot : String

      def initialize(name, @webroot)
        super(name)
      end
    end

    # HTTP-01 : Bezel écoute lui-même. `stop_command` libère le port avant,
    # `start_command` relance le service après, même en cas d'échec.
    struct Standalone < SolverSettings
      getter addresses : Array(String)
      getter port : Int32
      getter stop_command : Command?
      getter start_command : Command?

      def initialize(name, @addresses, @port, @stop_command, @start_command)
        super(name)
      end
    end

    # DNS-01 par scripts. `credentials` nomme les variables du coffre à
    # transmettre aux scripts dans leur environnement.
    struct DnsHook < SolverSettings
      getter present_command : Command
      getter cleanup_command : Command
      getter propagation_seconds : Int32
      getter credentials : Array(String)
      getter resolver : Socket::IPAddress?

      def initialize(name, @present_command, @cleanup_command, @propagation_seconds, @credentials, @resolver = nil)
        super(name)
      end

      def dns? : Bool
        true
      end
    end

    # DNS-01 par un fournisseur intégré. `zones` liste les zones que Bezel a
    # le droit de modifier chez ce fournisseur.
    struct Dns < SolverSettings
      getter provider : String
      getter zones : Array(String)
      getter propagation_seconds : Int32
      getter resolver : Socket::IPAddress?

      def initialize(name, @provider, @zones, @propagation_seconds, @resolver = nil)
        super(name)
      end

      def dns? : Bool
        true
      end

      # La plus précise des zones qui contiennent *domain*.
      def zone_for(domain : String) : String?
        zones.select { |zone| Domain.within?(domain, zone) }.max_by?(&.size)
      end
    end

    # Certificat à obtenir et à renouveler.
    record Certificate,
      domains : Array(String),
      account : Account,
      solver : SolverSettings,
      renew_days : Int32,
      key_type : String,
      challenge_aliases : Hash(String, String),
      pre_hook : Command?,
      post_hook : Command?,
      deploy_hook : Command?,
      reload : Command? do
      # Nom principal : le premier domaine. Il identifie le certificat.
      def name : String
        domains.first
      end

      # Domaine sous lequel écrire `_acme-challenge` pour valider *domain*
      # (avec ou sans `*.`) : son alias s'il en a un, lui-même sinon.
      def challenge_domain(domain : String) : String
        base = Domain.base(domain)
        challenge_aliases[base]? || base
      end
    end

    getter vault : Vault
    getter accounts : Hash(String, Account)
    getter solvers : Hash(String, SolverSettings)
    getter certificates : Array(Certificate)

    # Lit et valide un fichier. Lève `ConfigError`.
    def self.load(path : String = DEFAULT_PATH) : Config
      raise ConfigError.new("config.not_found", path: path) unless File.exists?(path)
      # Les hooks de ce fichier sont exécutés : qui l'écrit commande Bezel.
      {path, File.realpath(path)}.each { |name| refuse(Trust.directory_problem(name)) }
      source = File.open(path) do |file|
        refuse(Trust.problem(path, file.info))
        file.gets_to_end
      end
      parse(source)
    rescue ex : IO::Error
      raise ConfigError.new("config.unreadable", path: path, reason: ex.os_error.try(&.message))
    end

    private def self.refuse(problem : Trust::Problem?) : Nil
      return unless problem
      if owner = problem.owner
        raise ConfigError.new("config.owner", path: problem.path, owner: owner)
      end
      raise ConfigError.new("config.permissions", path: problem.path, mode: problem.mode)
    end

    # Valide un texte TOML. Lève `ConfigError`.
    def self.parse(source : String) : Config
      new(Table.new(read(source)))
    end

    private def self.read(source : String) : Hash(String, TOML::Type)
      TOML.parse_to_hash(source)
    rescue ex : TOML::ParseError
      # Le message du parseur peut citer une valeur : il n'est pas repris.
      # Il ne donne la position que pour une erreur de syntaxe.
      raise ConfigError.new("config.structure") if ex.line.zero?
      raise ConfigError.new("config.syntax", line: ex.line, column: ex.column)
    rescue
      # Le parseur ne lève pas que ses propres erreurs : un nombre trop grand,
      # une date impossible.
      raise ConfigError.new("config.structure")
    end

    private def initialize(root : Table)
      if root.integer("version", FORMAT, 1..Int32::MAX) != FORMAT
        raise ConfigError.new("config.unsupported_version", supported: FORMAT)
      end
      root.allow("version", "vault", "accounts", "solvers", "certificates")
      @vault = root.table?("vault").try { |table| read_vault(table) } || Vault.new
      @accounts = root.named_tables("accounts").map { |name, table| {name, read_account(name, table)} }.to_h
      @solvers = root.named_tables("solvers").map { |name, table| {name, read_solver(name, table)} }.to_h
      @certificates = [] of Certificate
      root.tables("certificates").each do |table|
        certificate = read_certificate(table)
        if @certificates.any? { |other| other.name == certificate.name }
          raise ConfigError.new("config.duplicate_certificate", path: table.at("domains"), domain: certificate.name)
        end
        @certificates << certificate
      end
    end

    # Certificat dont le nom principal est *name*.
    def certificate(name : String) : Certificate?
      certificates.find { |certificate| certificate.name == name }
    end

    private def read_vault(table : Table) : Vault
      case table.string?("source") || "age"
      when "age"
        table.allow("source", "file", "identity", "age")
        defaults = Vault.new
        Vault.new(
          file: table.absolute_path?("file") || defaults.file,
          identity: table.absolute_path?("identity") || defaults.identity,
          age: table.absolute_path?("age"),
        )
      when "environment"
        table.allow("source")
        Vault.new(environment: true)
      else
        raise ConfigError.new("config.unknown_source", path: table.at("source"), known: Vault::SOURCES.join(", "))
      end
    end

    private def read_account(name : String, table : Table) : Account
      table.allow("directory", "contacts", "accept_terms", "eab", "ca_file")
      directory = table.string("directory")
      raise ConfigError.new("config.invalid_directory", path: table.at("directory")) unless directory_url?(directory)
      contacts = table.strings?("contacts") || [] of String
      unless contacts.all? { |contact| contact?(contact) }
        raise ConfigError.new("config.invalid_contact", path: table.at("contacts"))
      end
      eab = table.table?("eab").try do |keys|
        keys.allow("kid_env", "hmac_key_env")
        Eab.new(keys.reference("kid_env"), keys.reference("hmac_key_env"))
      end
      Account.new(name, directory, contacts, table.boolean("accept_terms", false), eab, table.absolute_path?("ca_file"))
    end

    # HTTPS est obligatoire (RFC 8555, section 6.1). Un mot de passe dans
    # l'URL serait un secret écrit en clair.
    private def directory_url?(text : String) : Bool
      uri = URI.parse(text)
      uri.scheme == "https" && !uri.host.presence.nil? && uri.userinfo.nil? &&
        uri.fragment.nil? && !text.matches?(/[\s\p{Cc}]/)
    rescue URI::Error
      false
    end

    # Une seule adresse par URL, sans champ d'en-tête (RFC 8555, section 7.3).
    private def contact?(text : String) : Bool
      match = text.match(/\Amailto:[^\s@,?%]+@([^\s@,?%]+)\z/)
      !match.nil? && text.ascii_only? && !Domain.parse(match[1]).nil?
    end

    private def read_solver(name : String, table : Table) : SolverSettings
      case table.string("type")
      when "webroot"
        table.allow("type", "webroot")
        Webroot.new(name, table.absolute_path("webroot"))
      when "standalone" then read_standalone(name, table)
      when "dns-hook"
        table.allow("type", "present_command", "cleanup_command", "propagation_seconds", "credentials", "resolver")
        DnsHook.new(name, table.command("present_command"), table.command("cleanup_command"),
          propagation(table), table.references?("credentials") || [] of String, resolver(table))
      when "dns"
        table.allow("type", "provider", "zones", "propagation_seconds", "resolver")
        provider = table.string("provider")
        raise ConfigError.new("config.invalid_name", path: table.at("provider")) unless provider.matches?(Table::NAME)
        zones = (table.strings?("zones") || table.missing("zones")).map { |zone| table.domain("zones", zone) }
        Dns.new(name, provider, zones, propagation(table), resolver(table))
      else
        raise ConfigError.new("config.unknown_solver_type", path: table.at("type"),
          known: SOLVER_TYPES.join(", "))
      end
    end

    private def propagation(table : Table) : Int32
      table.integer("propagation_seconds", DEFAULT_PROPAGATION_SECONDS, 0..3600)
    end

    private def resolver(table : Table) : Socket::IPAddress?
      return unless text = table.string?("resolver")
      Resolver.parse_address(text) || raise ConfigError.new("config.invalid_resolver", path: table.at("resolver"))
    end

    private def read_standalone(name : String, table : Table) : Standalone
      table.allow("type", "addresses", "port", "stop_command", "start_command")
      addresses = table.strings?("addresses") || ["0.0.0.0"]
      unless addresses.all? { |address| Socket::IPAddress.valid?(address) }
        raise ConfigError.new("config.invalid_address", path: table.at("addresses"))
      end
      stop = table.command?("stop_command")
      start = table.command?("start_command")
      raise ConfigError.new("config.missing", path: table.at("start_command")) if stop && !start
      raise ConfigError.new("config.missing", path: table.at("stop_command")) if start && !stop
      Standalone.new(name, addresses, table.integer("port", 80, 1..65535), stop, start)
    end

    private def read_certificate(table : Table) : Certificate
      table.allow("domains", "account", "solver", "renew_days", "key_type", "challenge_aliases",
        "pre_hook", "post_hook", "deploy_hook", "reload")
      domains = (table.strings?("domains") || table.missing("domains")).map do |domain|
        table.domain("domains", domain, wildcard: true)
      end
      if domains.uniq.size != domains.size
        raise ConfigError.new("config.duplicate_domain", path: table.at("domains"))
      end
      key_type = table.string?("key_type") || DEFAULT_KEY_TYPE
      if key_type != DEFAULT_KEY_TYPE
        raise ConfigError.new("config.unknown_key_type", path: table.at("key_type"), known: DEFAULT_KEY_TYPE)
      end
      account = @accounts[table.string("account")]? ||
                raise ConfigError.new("config.unknown_account", path: table.at("account"))
      solver = @solvers[table.string("solver")]? ||
               raise ConfigError.new("config.unknown_solver", path: table.at("solver"))
      certificate = Certificate.new(
        domains: domains,
        account: account,
        solver: solver,
        renew_days: table.integer("renew_days", DEFAULT_RENEW_DAYS, 1..365),
        key_type: key_type,
        challenge_aliases: read_aliases(table, domains, solver),
        pre_hook: table.command?("pre_hook"),
        post_hook: table.command?("post_hook"),
        deploy_hook: table.command?("deploy_hook"),
        reload: table.command?("reload"),
      )
      check_solver(table, certificate)
      certificate
    end

    # Alias DNS : domaine du certificat, sans `*.`, vers le domaine que vise
    # le CNAME `_acme-challenge.<domaine>`, sans son propre préfixe.
    private def read_aliases(table : Table, domains : Array(String), solver : SolverSettings) : Hash(String, String)
      aliases = {} of String => String
      return aliases unless entries = table.table?("challenge_aliases")
      raise ConfigError.new("config.alias_without_dns", path: entries.path, solver: solver.name) unless solver.dns?
      bases = domains.map { |domain| Domain.base(domain) }
      entries.keys.each do |key|
        domain = entries.domain(key, key)
        raise ConfigError.new("config.unknown_alias", path: entries.path, domain: domain) unless bases.includes?(domain)
        aliases[domain] = entries.domain(key, entries.string(key))
      end
      aliases
    end

    private def check_solver(table : Table, certificate : Certificate) : Nil
      solver = certificate.solver
      if !solver.dns? && (wildcard = certificate.domains.find { |domain| Domain.wildcard?(domain) })
        raise ConfigError.new("config.wildcard_without_dns", path: table.at("solver"), domain: wildcard)
      end
      return unless solver.is_a?(Dns)
      certificate.domains.each do |domain|
        target = certificate.challenge_domain(domain)
        next if solver.zone_for(target)
        raise ConfigError.new("config.outside_zones", path: table.at("solver"), domain: target, solver: solver.name)
      end
    end
  end
end
