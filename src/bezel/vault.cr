require "system/user"
require "toml"
require "./config"
require "./error"
require "./runner"

lib LibC
  fun geteuid : UidT
end

module Bezel
  # Identifiants des fournisseurs DNS et des comptes EAB, désignés par leur
  # nom de variable (`GANDI_PAT`).
  #
  # Par défaut, ils viennent d'un coffre TOML chiffré avec `age`. Son contenu
  # est celui des coffres de Beryl, des tables de variables dont le nom est
  # libre :
  #
  # ```toml
  # [gandi]
  # GANDI_PAT = "…"
  # ```
  #
  # Rien n'est lu avant la première demande. Une valeur ne sort que par
  # `fetch` et `fetch?` : ni `inspect`, ni une erreur ne la montrent.
  #
  # Le déchiffrement n'utilise pas le shard `secrets`, qui recopie l'identité
  # dans un fichier temporaire lisible par tous pendant un instant, et qui
  # cherche `age` dans le `PATH`. Ici l'identité passe par l'entrée standard
  # d'un programme désigné par un chemin absolu. Les fichiers sont les mêmes.
  class Vault
    # Emplacements de `age` : paquet FreeBSD, Homebrew, paquet Linux.
    AGE_PATHS = {"/usr/local/bin/age", "/opt/homebrew/bin/age", "/usr/bin/age"}

    # Identités admises. Une identité de greffon (`AGE-PLUGIN-…`) ferait
    # chercher un autre programme dans le `PATH`.
    private IDENTITY = /\AAGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+\z/

    private TIMEOUT = 30.seconds

    # Taille maximale d'une identité ou d'un coffre.
    private MAX_SIZE = 1 << 20

    # Valeurs distinctes de chaque variable, toutes tables réunies. `nil`
    # tient lieu d'une valeur qui n'est pas une chaîne.
    @variables : Hash(String, Set(String?))? = nil

    def initialize(@settings : Config::Vault = Config::Vault.new)
    end

    # Valeur d'une variable. Lève `VaultError` si elle est absente ou vide.
    def fetch(name : String) : String
      fetch?(name) || begin
        raise VaultError.new("vault.missing_in_environment", variable: name) if @settings.environment?
        raise VaultError.new("vault.missing_variable", variable: name, path: @settings.file)
      end
    end

    # Comme `fetch`, mais rend `nil` si la variable est absente ou vide. Un
    # coffre absent ou illisible reste une erreur.
    def fetch?(name : String) : String?
      return ENV[name]?.presence if @settings.environment?
      return unless values = variables[name]?
      raise VaultError.new("vault.ambiguous", variable: name, path: @settings.file) if values.size > 1
      value = values.first || raise VaultError.new("vault.not_string", variable: name, path: @settings.file)
      value.presence
    end

    # Plusieurs variables à la fois, toutes obligatoires.
    def fetch_all(names : Array(String)) : Hash(String, String)
      names.to_h { |name| {name, fetch(name)} }
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end

    def pretty_print(pp : PrettyPrint) : Nil
      pp.text(to_s)
    end

    # Contenu du coffre, déchiffré une seule fois.
    private def variables : Hash(String, Set(String?))
      @variables ||= begin
        found = Hash(String, Set(String?)).new { |hash, name| hash[name] = Set(String?).new }
        parse(decrypt).each do |key, value|
          if value.is_a?(Hash)
            value.each { |name, item| found[name] << text(item) }
          else
            found[key] << text(value)
          end
        end
        found
      end
    end

    private def text(value : TOML::Type) : String?
      value if value.is_a?(String) && !value.includes?('\0')
    end

    private def parse(text : String) : Hash(String, TOML::Type)
      TOML.parse_to_hash(text)
    rescue TOML::ParseError
      # Le message du parseur peut citer un secret.
      raise VaultError.new("vault.invalid_toml", path: @settings.file)
    end

    private def decrypt : String
      identity = read_identity
      # Qui peut remplacer le coffre choisit les identifiants de Bezel : age
      # ne dit pas qui a chiffré un fichier.
      path = File.expand_path(@settings.file)
      raise VaultError.new("vault.file_missing", path: path) unless File.exists?(path)
      open(path) do |info|
        check_owner(path, info) unless info.owner_id == "0"
        check_mode(path, info, 0o022)
      end
      begin
        Runner.capture([program, "--decrypt", "--identity", "-", path], identity, timeout: TIMEOUT)
      rescue ex : CommandError
        raise ex unless ex.key == "command.failed"
        raise VaultError.new("vault.undecipherable", path: path, identity: @settings.identity)
      end
    end

    private def read_identity : String
      path = @settings.identity
      raise VaultError.new("vault.identity_missing", path: path) unless File.exists?(path)
      text = open(path) do |info, file|
        check_owner(path, info)
        check_mode(path, info, 0o077)
        file.gets_to_end
      end
      keys = text.lines.map(&.strip).reject { |line| line.empty? || line.starts_with?('#') }
      if keys.empty? || !keys.all?(IDENTITY)
        raise VaultError.new("vault.invalid_identity", path: path)
      end
      "#{keys.join('\n')}\n"
    end

    # Ouvre un fichier ordinaire, et donne au bloc les droits du fichier
    # réellement ouvert.
    private def open(path : String, &)
      info = File.info?(path)
      raise VaultError.new("vault.not_file", path: path) unless info && info.type.file? && info.size <= MAX_SIZE
      File.open(path) { |file| yield file.info, file }
    rescue ex : IO::Error
      raise VaultError.new("vault.unreadable", path: path, reason: ex.os_error.try(&.message))
    end

    private def check_owner(path : String, info : File::Info) : Nil
      return if info.owner_id == LibC.geteuid.to_s
      owner = System::User.find_by?(id: info.owner_id).try(&.username) || info.owner_id
      raise VaultError.new("vault.owner", path: path, owner: owner)
    end

    private def check_mode(path : String, info : File::Info, forbidden : Int32) : Nil
      return if info.permissions.value & forbidden == 0
      raise VaultError.new("vault.permissions", path: path, mode: info.permissions.value.to_s(8, precision: 4))
    end

    # Chemin de `age`. Ce programme reçoit l'identité : seuls root et
    # l'utilisateur courant doivent pouvoir le modifier.
    private def program : String
      path = @settings.age || AGE_PATHS.find { |candidate| File.exists?(candidate) }
      info = path.try { |candidate| File.info?(candidate) }
      raise VaultError.new("vault.age_missing", path: path || AGE_PATHS.first) unless path && info
      check_owner(path, info) unless info.owner_id == "0"
      check_mode(path, info, 0o022)
      path
    end
  end
end
