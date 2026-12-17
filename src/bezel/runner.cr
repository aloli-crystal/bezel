require "./error"

module Bezel
  # Exécution des programmes externes : hooks, services, `age`.
  #
  # * Une commande est une liste d'arguments dont le programme est un chemin
  #   absolu : ni interpréteur de commandes, ni recherche dans le `PATH`.
  # * L'environnement du programme est reconstruit. Une variable de Bezel
  #   n'est jamais transmise par accident, ce qui compte quand Bezel a reçu
  #   des identifiants par son propre environnement.
  # * Un délai maximal arrête un programme bloqué.
  # * Les sorties ne sont ni affichées ni journalisées, car elles peuvent
  #   contenir un secret. Elles vont dans `/dev/null` : un service lancé par
  #   la commande garderait ouvert un tube vers Bezel, qui l'attendrait sans
  #   fin.
  module Runner
    # `PATH` des programmes lancés, indépendant de celui de l'utilisateur.
    PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"

    # Variables de Bezel transmises telles quelles.
    INHERITED = {"HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TZ"}

    DEFAULT_TIMEOUT = 2.minutes

    # Temps laissé à un programme pour s'arrêter de lui-même.
    private GRACE = 5.seconds

    # Taille maximale d'une sortie lue par `capture`.
    private CAPTURE_LIMIT = 1 << 20

    # Exécute *command* et attend sa fin. Lève `CommandError` si elle ne
    # démarre pas, échoue ou dépasse *timeout*.
    def self.run(command : Array(String), env = {} of String => String,
                 timeout : Time::Span = DEFAULT_TIMEOUT) : Nil
      status, _ = execute(command, env, timeout, nil, false)
      check(command, status)
    end

    # Comme `run`, en donnant *input* sur l'entrée standard, et rend la
    # sortie standard. À réserver à `age` : la sortie est un secret.
    def self.capture(command : Array(String), input : String, env = {} of String => String,
                     timeout : Time::Span = DEFAULT_TIMEOUT) : String
      status, output = execute(command, env, timeout, input, true)
      check(command, status)
      output
    end

    # Environnement complet donné à un programme.
    def self.environment(extra : Hash(String, String)) : Hash(String, String)
      env = {"PATH" => PATH}
      INHERITED.each { |name| ENV[name]?.try { |value| env[name] = value } }
      env.merge(extra)
    end

    private def self.execute(command, env, timeout, input, capture) : {Process::Status, String}
      program = command.first
      check_program(program)
      process = begin
        Process.new(program, command[1..], env: environment(env), clear_env: true,
          input: input ? Process::Redirect::Pipe : Process::Redirect::Close,
          output: capture ? Process::Redirect::Pipe : Process::Redirect::Close,
          error: Process::Redirect::Close)
      rescue ex : IO::Error
        raise CommandError.new("command.not_started", program: program, reason: ex.os_error.try(&.message))
      end
      spawn { feed(process.input, input) } if input
      done = Channel({Process::Status, String}).new(1)
      spawn do
        output = capture ? read(process.output) : ""
        done.send({process.wait, output})
      end
      select
      when result = done.receive
        result
      when timeout(timeout)
        stop(process, done)
        raise CommandError.new("command.timeout", program: program, seconds: timeout.total_seconds.to_i)
      end
    end

    private def self.check(command : Array(String), status : Process::Status) : Nil
      return if status.success?
      raise CommandError.new("command.failed", program: command.first, status: status)
    end

    # Qui peut modifier le programme agit avec les droits de Bezel.
    private def self.check_program(program : String) : Nil
      info = File.info?(program) if program.starts_with?('/')
      unless info && info.type.file? && File::Info.executable?(program)
        raise CommandError.new("command.not_found", program: program)
      end
      raise CommandError.new("command.world_writable", program: program) if info.permissions.other_write?
    end

    private def self.feed(pipe : IO, input : String) : Nil
      pipe.print(input)
      pipe.close
    rescue IO::Error
      # Le programme n'a pas tout lu : son code de sortie dira pourquoi.
    end

    private def self.read(pipe : IO) : String
      memory = IO::Memory.new
      IO.copy(pipe, memory, CAPTURE_LIMIT)
      memory.to_s
    rescue IO::Error
      ""
    end

    private def self.stop(process : Process, done) : Nil
      {true, false}.each do |graceful|
        process.terminate(graceful: graceful)
        select
        when done.receive
          return
        when timeout(GRACE)
        end
      end
    rescue RuntimeError
      # Le programme vient de se terminer.
    end
  end
end
