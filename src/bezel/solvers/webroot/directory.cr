require "c/fcntl"
require "c/sys/stat"
require "random/secure"
require "../../error"

lib LibC
  fun bezel_openat = openat(fd : Int, path : Char*, flags : Int, ...) : Int
  fun bezel_mkdirat = mkdirat(fd : Int, path : Char*, mode : ModeT) : Int
  fun bezel_renameat = renameat(from_fd : Int, from : Char*, to_fd : Int, to : Char*) : Int
  fun bezel_unlinkat = unlinkat(fd : Int, path : Char*, flags : Int) : Int
end

module Bezel::Solvers
  class Webroot < Solver
    # Répertoire ouvert. Ses entrées sont désignées par rapport à son
    # descripteur : remplacer un répertoire par un lien symbolique pendant
    # une opération ne la détourne pas.
    private class Directory
      private DIRECTORY_MODE = 0o755
      private FILE_MODE      = 0o644

      def initialize(@path : String, @fd : Int32)
      end

      def self.open(path : String) : Directory
        fd = LibC.open(path, LibC::O_RDONLY | LibC::O_NONBLOCK | LibC::O_CLOEXEC)
        fail(path) if fd < 0
        new(path, fd)
      end

      # Sous-répertoire *name*, créé au besoin si *create*, `nil` s'il manque.
      # Un lien symbolique est refusé.
      def child(name : String, create : Bool) : Directory?
        made = create && LibC.bezel_mkdirat(@fd, name, DIRECTORY_MODE) == 0
        fail(name) if create && !made && Errno.value != Errno::EEXIST
        fd = open_entry(name, LibC::O_RDONLY | LibC::O_NONBLOCK) || return
        # Le umask a pu retirer des droits.
        if made && LibC.fchmod(fd, DIRECTORY_MODE) != 0
          LibC.close(fd)
          fail(name)
        end
        Directory.new(path(name), fd)
      end

      # Écrit *content* dans *name*, en une seule opération pour qui le lit.
      def write(name : String, content : String) : File::Info
        temporary = ".bezel-#{Random::Secure.hex(8)}"
        flags = LibC::O_WRONLY | LibC::O_CREAT | LibC::O_EXCL | LibC::O_NOFOLLOW | LibC::O_CLOEXEC
        fd = LibC.bezel_openat(@fd, temporary, flags, FILE_MODE)
        fail(name) if fd < 0
        begin
          info = with_io(fd) do |io|
            fail(name) if LibC.fchmod(fd, FILE_MODE) != 0
            io.print(content)
            io.flush
            io.info
          end
          fail(name) if LibC.bezel_renameat(@fd, temporary, @fd, name) != 0
          info
        rescue ex
          LibC.bezel_unlinkat(@fd, temporary, 0)
          raise ex
        end
      end

      # Supprime *name* s'il est toujours le fichier décrit par *created*.
      def delete(name : String, created : File::Info) : Nil
        fd = open_entry(name, LibC::O_RDONLY | LibC::O_NONBLOCK) || return
        return unless with_io(fd, &.info.same_file?(created))
        if LibC.bezel_unlinkat(@fd, name, 0) != 0 && Errno.value != Errno::ENOENT
          fail(name)
        end
      end

      def close : Nil
        return if @fd < 0
        LibC.close(@fd)
        @fd = -1
      end

      private def with_io(fd : Int32, &)
        io = IO::FileDescriptor.new(handle: fd)
        begin
          yield io
        ensure
          io.close
        end
      end

      private def open_entry(name : String, flags : Int32) : Int32?
        fd = LibC.bezel_openat(@fd, name, flags | LibC::O_NOFOLLOW | LibC::O_CLOEXEC)
        return fd if fd >= 0
        case Errno.value
        when Errno::ENOENT then nil
        when Errno::ELOOP, Errno::EMLINK # EMLINK : FreeBSD
          raise SolverError.new("solver.symlink", path: path(name))
        else fail(name)
        end
      end

      private def path(name : String) : String
        File.join(@path, name)
      end

      private def fail(name : String) : NoReturn
        Directory.fail(path(name))
      end

      protected def self.fail(path : String) : NoReturn
        raise SolverError.new("solver.webroot_failed", path: path, reason: Errno.value.message)
      end
    end
  end
end
