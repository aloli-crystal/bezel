require "system/user"

lib LibC
  fun geteuid : UidT
end

module Bezel
  # Qui peut modifier un fichier dont Bezel suit le contenu agit avec ses
  # droits. Seuls root et l'utilisateur courant doivent donc en être capables.
  module Trust
    # Droits d'écriture du groupe et des autres.
    WRITABLE = 0o022

    # Ce qui est refusé : un propriétaire, ou des droits s'il est `nil`.
    record Problem, path : String, owner : String?, mode : String

    # Examine les droits *info* de *path*.
    def self.problem(path : String, info : File::Info, forbidden : Int32 = WRITABLE, root : Bool = true) : Problem?
      mode = info.permissions.value
      text = mode.to_s(8, precision: 4)
      unless info.owner_id == LibC.geteuid.to_s || (root && info.owner_id == "0")
        owner = System::User.find_by?(id: info.owner_id).try(&.username) || info.owner_id
        return Problem.new(path, owner, text)
      end
      Problem.new(path, nil, text) if mode & forbidden != 0
    end

    # Examine le répertoire de *path* : qui peut y écrire peut remplacer le
    # fichier, quels que soient ses droits. Dans un répertoire comme `/tmp`, le
    # bit collant l'empêche.
    def self.directory_problem(path : String) : Problem?
      directory = File.dirname(path)
      info = File.info(directory)
      problem(directory, info, info.flags.sticky? ? 0 : WRITABLE)
    end
  end
end
