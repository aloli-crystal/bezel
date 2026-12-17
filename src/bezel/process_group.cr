require "c/fcntl"
require "c/signal"
require "c/unistd"

lib LibC
  fun bezel_setsid = setsid : PidT
end

module Bezel
  # Programme lancé dans sa propre session, donc à la tête de son propre groupe
  # de processus : un signal atteint aussi ce qu'il a lancé.
  #
  # `Process.new` ne le permet pas, et changer le groupe après coup est refusé
  # par le système une fois le programme démarré. La session, plutôt qu'un
  # simple groupe, détache aussi du terminal : un `sudo` qui veut un mot de
  # passe échoue aussitôt au lieu d'attendre.
  #
  # Un programme qui ouvre lui-même une session (un service qui passe en
  # arrière-plan) quitte le groupe, ce qui est voulu.
  class ProcessGroup
    private POLL = 20.milliseconds

    # Même valeur sur FreeBSD, macOS et Linux ; absente de Crystal.
    private F_DUPFD = 0

    getter process : Process
    @id : LibC::PidT

    # Lance *command*, dont le premier élément est un chemin, avec *env* pour
    # seul environnement. Lève `IO::Error` ou `ArgumentError` s'il ne démarre
    # pas.
    def initialize(command : Array(String), env : Hash(String, String),
                   input : IO::FileDescriptor, output : IO::FileDescriptor, error : IO::FileDescriptor)
      # Tout est prêt avant `fork` : l'enfant ne doit rien allouer.
      arguments = command.map(&.check_no_null_byte.to_unsafe) << Pointer(UInt8).null
      variables = env.map { |name, value| "#{name}=#{value}".check_no_null_byte.to_unsafe } << Pointer(UInt8).null
      streams = StaticArray[input.fd, output.fd, error.fd]
      reader, writer = IO.pipe
      begin
        @id = fork(arguments.to_unsafe, variables.to_unsafe, streams, writer.fd)
        @process = ProcessGroup.process(@id)
        writer.close
        # Fermé sans rien dire par un démarrage réussi.
        code = Bytes.new(sizeof(Int32))
        if reader.read_fully?(code)
          @process.wait
          raise IO::Error.from_os_error("exec", Errno.new(IO::ByteFormat::SystemEndian.decode(Int32, code)))
        end
      ensure
        reader.close
        writer.close
      end
    end

    # Le constructeur interne de `Process` a changé avec Crystal 1.21.
    protected def self.process(pid : LibC::PidT) : Process
      {% if compare_versions(Crystal::VERSION, "1.21.0") >= 0 %}
        Process.new(Crystal::System::Process.new(pid))
      {% else %}
        Process.new(pid)
      {% end %}
    end

    # Envoie *signal* à tout le groupe. Rend faux si aucun de ses processus ne
    # l'a reçu : il n'y en a plus, ou ils ont d'autres droits (`sudo`).
    def signal(signal : Signal) : Bool
      LibC.kill(-@id, signal) == 0
    end

    # Vrai tant qu'un processus du groupe existe, même hors de portée.
    def alive? : Bool
      LibC.kill(-@id, 0) == 0 || Errno.value != Errno::ESRCH
    end

    # Attend la fin de tout le groupe, au plus *limit*.
    def finished?(limit : Time::Span) : Bool
      deadline = Time.instant + limit
      while alive?
        return false if Time.instant >= deadline
        sleep POLL
      end
      true
    end

    # Les signaux sont bloqués jusqu'à `exec` : l'enfant transmettrait sinon
    # les siens à Bezel, dont il partage les descripteurs.
    private def fork(arguments, variables, streams, failure) : LibC::PidT
      all = uninitialized LibC::SigsetT
      previous = uninitialized LibC::SigsetT
      LibC.sigfillset(pointerof(all))
      LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(all), pointerof(previous))
      pid = LibC.fork
      ProcessGroup.execute(arguments, variables, streams, failure) if pid == 0
      errno = Errno.value
      LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(previous), nil)
      raise IO::Error.from_os_error("fork", errno) if pid < 0
      pid
    end

    # Dans l'enfant : seulement des appels au système.
    protected def self.execute(arguments : LibC::Char**, variables : LibC::Char**,
                               streams : StaticArray(Int32, 3), failure : Int32) : NoReturn
      LibC.bezel_setsid
      # Au-delà de 2 : Bezel a pu être lancé avec une entrée ou une sortie
      # fermée, dont le numéro a resservi.
      failure = LibC.fcntl(failure, F_DUPFD, 3)
      LibC.fcntl(failure, LibC::F_SETFD, LibC::FD_CLOEXEC)
      copies = streams
      index = 0
      while index < 3
        copies.to_unsafe[index] = LibC.fcntl(streams.to_unsafe[index], F_DUPFD, 3)
        index &+= 1
      end
      index = 0
      while index < 3
        copy = copies.to_unsafe[index]
        LibC.dup2(copy, index)
        LibC.fcntl(index, LibC::F_SETFL, LibC.fcntl(index, LibC::F_GETFL) & ~LibC::O_NONBLOCK)
        LibC.close(copy)
        index &+= 1
      end
      reset_signals
      LibC.execve(arguments.value, arguments, variables)
      code = Errno.value.value
      LibC.write(failure, pointerof(code).as(Void*), sizeof(Int32))
      LibC._exit(127)
    end

    # Rend son effet par défaut à un signal, sauf s'il est ignoré.
    private def self.default(signal : Int32) : Nil
      LibC.sigaction(signal, nil, out action)
      LibC.signal(signal, LibC::SIG_DFL) if action.sa_sigaction.pointer != LibC::SIG_IGN.pointer
    end

    # `exec` rend leur effet par défaut aux signaux que Bezel traite, mais pas
    # à ceux qu'il ignore : Crystal ignore SIGPIPE. Un SIGHUP ignoré par
    # `nohup` doit le rester.
    private def self.reset_signals : Nil
      default(LibC::SIGTERM)
      default(LibC::SIGINT)
      default(LibC::SIGHUP)
      default(LibC::SIGCHLD)
      LibC.signal(LibC::SIGPIPE, LibC::SIG_DFL)
      none = uninitialized LibC::SigsetT
      LibC.sigemptyset(pointerof(none))
      LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(none), nil)
    end
  end
end
