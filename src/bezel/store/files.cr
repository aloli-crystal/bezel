require "file_utils"
require "system/user"
require "../error"

lib LibC
  fun geteuid : UidT
end

class Bezel::Store
  # Accès au système de fichiers pour des données sensibles.
  #
  # Rien n'est lu ni écrit hors de répertoires qui appartiennent à
  # l'utilisateur courant et que lui seul peut modifier. Aucun lien
  # symbolique n'est suivi. Un fichier naît en 0600 sous un nom temporaire,
  # puis `rename` le met en place en une seule opération.
  private module Files
    extend self

    DIRECTORY_MODE = 0o700
    TEMPORARY      = ".tmp-"

    # Crée un répertoire en 0700 s'il manque, puis le vérifie.
    def make_directory(path : String) : Nil
      begin
        Dir.mkdir(path, DIRECTORY_MODE)
        sync_directory(File.dirname(path))
      rescue File::AlreadyExistsError
      end
      directory?(path)
    end

    # Vérifie un répertoire de Bezel. Faux s'il n'existe pas.
    def directory?(path : String) : Bool
      return false unless info = File.info?(path, follow_symlinks: false)
      raise StoreError.new("store.symlink", path: path) if info.type.symlink?
      raise StoreError.new("store.not_directory", path: path) unless info.type.directory?
      check_access(path, info, 0o022)
      true
    end

    # Vérifie le propriétaire, et l'absence des permissions *forbidden*.
    def check_access(path : String, info : File::Info, forbidden : Int32) : Nil
      if info.owner_id != LibC.geteuid.to_s
        owner = System::User.find_by?(id: info.owner_id).try(&.username) || info.owner_id
        raise StoreError.new("store.owner", path: path, owner: owner)
      end
      if info.permissions.value & forbidden != 0
        raise StoreError.new("store.permissions", path: path, mode: info.permissions.value.to_s(8, precision: 4))
      end
    end

    # Contenu d'un fichier, ou `nil` s'il n'existe pas.
    def read(path : String) : String?
      return unless info = file_info?(path)
      File.open(path) do |file|
        check_same(path, info, file)
        file.gets_to_end
      end
    end

    # Ouvre, en le créant au besoin, un fichier vide qui porte un verrou.
    def open_lock(path : String) : File
      file_info?(path)
      file = File.open(path, "a", 0o600)
      begin
        info = file_info?(path) || raise StoreError.new("store.not_file", path: path)
        check_same(path, info, file)
      rescue ex
        file.close
        raise ex
      end
      file
    end

    # Remplace un fichier de façon atomique et durable.
    def write(path : String, content : String) : Nil
      directory = File.dirname(path)
      file_info?(path)
      clean(directory)
      # Créé en 0600 avec O_EXCL : jamais lisible par un autre, jamais
      # ouvert à travers un lien déjà en place.
      file = File.tempfile(TEMPORARY, nil, dir: directory)
      begin
        file.print(content)
        file.flush
        file.fsync
        file.close
        File.rename(file.path, path)
      rescue ex
        file.close unless file.closed?
        File.delete?(file.path)
        raise ex
      end
      sync_directory(directory)
    end

    # Fait pointer le lien *path* vers *target*, de façon atomique.
    def link(path : String, target : String) : Nil
      directory = File.dirname(path)
      clean(directory)
      temporary = File.join(directory, "#{TEMPORARY}#{Random::Secure.hex(8)}")
      File.symlink(target, temporary)
      begin
        File.rename(temporary, path)
      rescue ex
        File.delete?(temporary)
        raise ex
      end
      sync_directory(directory)
    end

    # Retire les fichiers temporaires d'une exécution interrompue. Sûr, car
    # toute écriture se fait sous le verrou.
    def clean(directory : String) : Nil
      Dir.each_child(directory) do |name|
        File.delete?(File.join(directory, name)) if name.starts_with?(TEMPORARY)
      end
    end

    # Rend durables les créations et les renommages d'un répertoire.
    def sync_directory(path : String) : Nil
      File.open(path, &.fsync)
    end

    private def file_info?(path : String) : File::Info?
      return unless info = File.info?(path, follow_symlinks: false)
      raise StoreError.new("store.symlink", path: path) if info.type.symlink?
      raise StoreError.new("store.not_file", path: path) unless info.type.file?
      check_access(path, info, 0o077)
      info
    end

    # Le fichier ouvert doit être celui qui a été vérifié.
    private def check_same(path : String, info : File::Info, file : File) : Nil
      raise StoreError.new("store.not_file", path: path) unless info.same_file?(file.info)
    end
  end
end
