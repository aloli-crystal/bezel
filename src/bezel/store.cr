require "random/secure"
require "./domain"
require "./error"
require "./store/files"
require "./store/records"

module Bezel
  # État de Bezel sur le disque : clés de compte, comptes, certificats.
  #
  # ```text
  # <état>/bezel/                           0700
  #   format                                numéro de version de l'arborescence
  #   lock                                  verrou (flock)
  #   accounts/<compte>/account.key         clé privée du compte
  #   accounts/<compte>/account.json
  #   certs/<domaine>/status.json           déploiement, dernier échec
  #   certs/<domaine>/current               lien vers la génération active
  #   certs/<domaine>/generations/<id>/     fullchain.pem, privkey.pem, certificate.json
  # ```
  #
  # La clé et la chaîne d'un certificat sont dans une même génération, et
  # seul le lien `current` change : elles sont toujours cohérentes, même
  # après une panne pendant un remplacement.
  #
  # `/var/db/acme` contient aussi les données d'`acme.sh` (`.acme.sh/`,
  # `certs/`) : Bezel ne sort jamais de son sous-répertoire `bezel/`.
  #
  # Une instance sert à une seule fibre à la fois.
  class Store
    DEFAULT_STATE_DIR = "/var/db/acme"

    # Sous-répertoire propre à Bezel dans le répertoire d'état.
    SUBDIRECTORY = "bezel"

    # Version de l'arborescence que ce code sait lire.
    FORMAT = 1

    private FORMAT_FILE = "format"
    private LOCK_FILE   = "lock"
    private CURRENT     = "current"
    private GENERATIONS = "generations"
    private GENERATION  = /\A\d{8}T\d{6}Z-[0-9a-f]{8}\z/
    private NAME        = /\A[a-z0-9][a-z0-9-]{0,62}\z/

    # Certificat présent sur le disque. `fullchain_path` et `privkey_path`
    # sont stables d'un renouvellement à l'autre : ce sont eux que les
    # services et les hooks utilisent. `fullchain` et `privkey` lisent la
    # même génération, donc une paire cohérente.
    class Certificate
      getter record : CertificateRecord
      getter fullchain_path : String
      getter privkey_path : String

      def initialize(@record, directory : String, @generation : String)
        @fullchain_path = File.join(directory, CURRENT, "fullchain.pem")
        @privkey_path = File.join(directory, CURRENT, "privkey.pem")
      end

      # Nom principal.
      def name : String
        record.domains.first
      end

      # Identifiant de la génération.
      def id : String
        File.basename(@generation)
      end

      def fullchain : String
        read("fullchain.pem")
      end

      def privkey : String
        read("privkey.pem")
      end

      private def read(file : String) : String
        path = File.join(@generation, file)
        Files.read(path) || raise StoreError.new("store.corrupt", path: path)
      end
    end

    # Répertoire de Bezel : `<répertoire d'état>/bezel`.
    getter root : String

    def initialize(state_dir : String = DEFAULT_STATE_DIR)
      @state_dir = File.expand_path(state_dir)
      @root = File.join(@state_dir, SUBDIRECTORY)
      @locked = false
    end

    # Vrai si quelque chose existe à l'emplacement de l'état.
    def exists? : Bool
      !File.info?(root, follow_symlinks: false).nil?
    end

    # Exécute le bloc sous le verrou exclusif, en créant l'arborescence au
    # besoin. Lève `StoreError` (`store.locked`) si un autre processus le
    # tient encore après *wait*. Le système libère le verrou si le processus
    # meurt. Un appel imbriqué sur la même instance est sans effet.
    def lock(wait : Time::Span = Time::Span.zero, &)
      return yield if @locked
      prepare_root
      file = Files.open_lock(path(LOCK_FILE))
      begin
        acquire(file, wait)
        initialize_format
        @locked = true
        yield
      ensure
        @locked = false
        file.close
      end
    end

    # Clé privée d'un compte au format PEM, ou `nil`.
    def account_key(name : String) : String?
      read_in(account_path(name), "account.key")
    end

    # Enregistre la clé d'un nouveau compte. À faire avant de créer le
    # compte chez l'autorité, pour ne jamais perdre la clé d'un compte
    # existant. Une clé déjà présente n'est remplacée que sur demande.
    def save_account_key(name : String, pem : String, replace : Bool = false) : Nil
      check_pem("account.key", pem, "PRIVATE KEY")
      lock do
        if !replace && account_key(name)
          raise StoreError.new("store.account_key_exists", account: name)
        end
        Files.write(File.join(make(account_path(name)), "account.key"), pem)
      end
    end

    def account(name : String) : AccountRecord?
      read_in(account_path(name), "account.json") do |path, text|
        parse(AccountRecord, path, text)
      end
    end

    def save_account(name : String, record : AccountRecord) : Nil
      lock do
        Files.write(File.join(make(account_path(name)), "account.json"), record.to_pretty_json)
      end
    end

    # Certificat dont le nom principal est *name*, ou `nil`.
    def certificate(name : String) : Certificate?
      load_certificate(certificate_path(name))
    end

    # Tous les certificats, triés par nom de répertoire.
    def certificates : Array(Certificate)
      directory = path("certs")
      return [] of Certificate unless ready? && Files.directory?(directory)
      Dir.children(directory).sort!.compact_map { |name| load_certificate(File.join(directory, name)) }
    end

    # Enregistre un certificat et sa clé, et remplace le précédent en une
    # seule opération. Au retour, tout est écrit sur le disque. La
    # génération précédente est conservée.
    def save_certificate(record : CertificateRecord, fullchain : String, privkey : String) : Certificate
      check_pem("fullchain.pem", fullchain, "CERTIFICATE")
      check_pem("privkey.pem", privkey, "PRIVATE KEY")
      directory = certificate_path(record.domains.first? || "")
      lock do
        make(directory)
        generations = File.join(directory, GENERATIONS)
        Files.make_directory(generations)
        previous = current_generation(directory)

        id = "#{Time.utc.to_s("%Y%m%dT%H%M%SZ")}-#{Random::Secure.hex(4)}"
        generation = File.join(generations, id)
        Files.make_directory(generation)
        Files.write(File.join(generation, "privkey.pem"), privkey)
        Files.write(File.join(generation, "fullchain.pem"), fullchain)
        Files.write(File.join(generation, "certificate.json"), record.to_pretty_json)

        activate(directory, id)
        prune(generations, keep: {id, previous})
        Certificate.new(record, directory, generation)
      end
    end

    # Suivi du certificat *name*, vide s'il n'y en a pas encore.
    def status(name : String) : Status
      read_in(certificate_path(name), "status.json") do |path, text|
        parse(Status, path, text)
      end || Status.new
    end

    def save_status(name : String, status : Status) : Nil
      lock do
        Files.write(File.join(make(certificate_path(name)), "status.json"), status.to_pretty_json)
      end
    end

    # Relit tout l'état et lève `StoreError` au premier défaut : permission,
    # propriétaire, lien, fichier manquant ou illisible. N'écrit rien.
    def verify : Nil
      accounts = path("accounts")
      if ready? && Files.directory?(accounts)
        Dir.each_child(accounts) do |name|
          account_key(name)
          account(name)
        end
      end
      certificates.each do |certificate|
        certificate.fullchain
        certificate.privkey
        status(certificate.name)
      end
    end

    # Rend une génération active. Avant cet appel, l'ancienne paire est en
    # place ; après, la nouvelle.
    protected def activate(directory : String, id : String) : Nil
      Files.link(File.join(directory, CURRENT), File.join(GENERATIONS, id))
    end

    private def path(name : String) : String
      File.join(root, name)
    end

    private def account_path(name : String) : String
      raise StoreError.new("store.invalid_name", name: name) unless name.matches?(NAME)
      File.join(root, "accounts", name)
    end

    private def certificate_path(name : String) : String
      domain = Domain.parse(name) || raise StoreError.new("store.invalid_name", name: name)
      File.join(root, "certs", Domain.directory_name(domain))
    end

    # Crée un répertoire `<racine>/<famille>/<nom>`.
    private def make(directory : String) : String
      Files.make_directory(File.dirname(directory))
      Files.make_directory(directory)
      directory
    end

    private def prepare_root : Nil
      begin
        Dir.mkdir(@state_dir, Files::DIRECTORY_MODE)
      rescue File::AlreadyExistsError
      end
      # Le répertoire d'état est choisi par l'administrateur et peut être un
      # lien. Son propriétaire doit être l'utilisateur courant : sinon, une
      # commande lancée en root créerait un état illisible pour `acme`.
      info = File.info(@state_dir)
      raise StoreError.new("store.not_directory", path: @state_dir) unless info.type.directory?
      Files.check_access(@state_dir, info, 0o002)
      Files.make_directory(root)
    end

    private def acquire(file : File, wait : Time::Span) : Nil
      deadline = Time.instant + wait
      loop do
        file.flock_exclusive(blocking: false)
        return
      rescue ex : IO::Error
        raise ex unless ex.os_error.in?(Errno::EAGAIN, Errno::EWOULDBLOCK)
        raise StoreError.new("store.locked", path: root) if Time.instant >= deadline
        sleep 100.milliseconds
      end
    end

    private def initialize_format : Nil
      Files.write(path(FORMAT_FILE), "#{FORMAT}\n") unless ready?
    end

    # Vrai si l'arborescence existe et porte la bonne version.
    private def ready? : Bool
      return false unless Files.directory?(root)
      if text = Files.read(path(FORMAT_FILE))
        raise StoreError.new("store.unsupported_format", path: root, supported: FORMAT) unless text == "#{FORMAT}\n"
        return true
      end
      # Sans numéro de version, seul un début de création est admis.
      stranger = Dir.children(root).any? { |name| name != LOCK_FILE && !name.starts_with?(Files::TEMPORARY) }
      raise StoreError.new("store.foreign", path: root) if stranger
      false
    end

    private def read_in(directory : String, file : String) : String?
      return unless ready? && Files.directory?(File.dirname(directory)) && Files.directory?(directory)
      Files.read(File.join(directory, file))
    end

    private def read_in(directory : String, file : String, &)
      read_in(directory, file).try { |text| yield File.join(directory, file), text }
    end

    private def load_certificate(directory : String) : Certificate?
      return unless ready? && Files.directory?(File.dirname(directory)) && Files.directory?(directory)
      return unless id = current_generation(directory)
      generations = File.join(directory, GENERATIONS)
      generation = File.join(generations, id)
      path = File.join(generation, "certificate.json")
      text = Files.read(path) if Files.directory?(generations) && Files.directory?(generation)
      raise StoreError.new("store.corrupt", path: path) unless text
      record = parse(CertificateRecord, path, text)
      raise StoreError.new("store.corrupt", path: path) if record.domains.empty?
      Certificate.new(record, directory, generation)
    end

    private def parse(type : T.class, path : String, text : String) : T forall T
      T.from_json(text)
    rescue JSON::Error
      raise StoreError.new("store.corrupt", path: path)
    end

    # Identifiant de la génération active. Le lien `current` n'est admis que
    # s'il a la forme exacte que Bezel lui donne.
    private def current_generation(directory : String) : String?
      path = File.join(directory, CURRENT)
      return unless info = File.info?(path, follow_symlinks: false)
      parent, _, id = File.readlink(path).partition('/') if info.type.symlink?
      return id if id && parent == GENERATIONS && id.matches?(GENERATION)
      raise StoreError.new("store.corrupt", path: path)
    end

    private def prune(generations : String, keep) : Nil
      Dir.each_child(generations) do |name|
        next if keep.includes?(name) || !name.matches?(GENERATION)
        FileUtils.rm_r(File.join(generations, name))
      end
      Files.sync_directory(generations)
    end

    # Filtre grossier contre une inversion : une clé privée écrite à la
    # place de la chaîne serait servie par le serveur web.
    private def check_pem(file : String, text : String, label : String) : Nil
      labels = text.scan(/^-----BEGIN ([A-Z0-9 ]+)-----/m).map(&.[1])
      return if !labels.empty? && labels.all? { |found| found == label || (label == "PRIVATE KEY" && found.ends_with?(" #{label}")) }
      raise StoreError.new("store.invalid_pem", file: file)
    end
  end
end
