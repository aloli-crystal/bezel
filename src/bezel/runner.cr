require "./error"
require "./process_group"
require "./trust"

module Bezel
  # Exécution des programmes externes : hooks, services, `age`.
  #
  # * Une commande est une liste d'arguments dont le programme est un chemin
  #   absolu : ni interpréteur de commandes, ni recherche dans le `PATH`.
  # * L'environnement du programme est reconstruit. Une variable de Bezel
  #   n'est jamais transmise par accident, ce qui compte quand Bezel a reçu
  #   des identifiants par son propre environnement.
  # * Un délai maximal arrête un programme bloqué, avec tout ce qu'il a lancé
  #   (voir `ProcessGroup`).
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

    # Temps laissé à un programme pour s'arrêter de lui-même, puis une fois tué.
    GRACE = 5.seconds

    # Taille maximale d'une sortie lue par `capture`.
    private CAPTURE_LIMIT = 1 << 20

    # Exécute *command* et attend sa fin. Lève `CommandError` si elle ne
    # démarre pas, échoue ou dépasse *timeout*.
    #
    # Bezel ne peut pas arrêter un programme qui a d'autres droits que lui, par
    # exemple par `sudo`. Il attend alors sa fin, au plus *linger*, et lève
    # l'erreur `command.still_running` s'il tourne toujours.
    def self.run(command : Array(String), env = {} of String => String,
                 timeout : Time::Span = DEFAULT_TIMEOUT, linger : Time::Span = GRACE) : Nil
      status, _ = execute(command, env, timeout, linger, nil, false)
      verify(command, status)
    end

    # Comme `run`, en donnant *input* sur l'entrée standard, et rend la
    # sortie standard. À réserver à `age` : la sortie est un secret.
    def self.capture(command : Array(String), input : String, env = {} of String => String,
                     timeout : Time::Span = DEFAULT_TIMEOUT) : String
      status, output = execute(command, env, timeout, GRACE, input, true)
      verify(command, status)
      output
    end

    # Environnement complet donné à un programme.
    def self.environment(extra : Hash(String, String)) : Hash(String, String)
      env = {"PATH" => PATH}
      INHERITED.each { |name| ENV[name]?.try { |value| env[name] = value } }
      env.merge(extra)
    end

    private def self.execute(command, env, timeout, linger, input, capture) : {Process::Status, String}
      check(command)
      program = command.first
      group, stdin, stdout = start(command, env, input, capture)
      spawn { feed(stdin, input) } if stdin && input
      done = Channel({Process::Status, String}).new(1)
      spawn do
        output = stdout ? read(stdout) : ""
        done.send({group.process.wait, output})
      end
      select
      when result = done.receive
        result
      when timeout(timeout)
        seconds = timeout.total_seconds.to_i
        raise CommandError.new("command.timeout", program: program, seconds: seconds) if stop(group, linger)
        raise CommandError.new("command.still_running", program: program, seconds: seconds)
      end
    ensure
      stdin.try(&.close) rescue nil
      stdout.try(&.close) rescue nil
    end

    # Lance le programme, et rend les tubes vers son entrée et sa sortie.
    private def self.start(command, env, input, capture)
      File.open(File::NULL, "r+") do |null|
        child_input, stdin = IO.pipe if input
        stdout, child_output = IO.pipe if capture
        begin
          group = ProcessGroup.new(command, environment(env), child_input || null, child_output || null, null)
          {group, stdin, stdout}
        ensure
          child_input.try(&.close)
          child_output.try(&.close)
        end
      end
    rescue ex : IO::Error
      raise CommandError.new("command.not_started", program: command.first, reason: ex.os_error.try(&.message))
    rescue ex : ArgumentError
      raise CommandError.new("command.not_started", program: command.first, reason: ex.class)
    end

    private def self.verify(command : Array(String), status : Process::Status) : Nil
      return if status.success?
      raise CommandError.new("command.failed", program: command.first, status: status)
    end

    # Lève `CommandError` si *command* ne peut pas être lancée. Qui peut
    # modifier le programme agit avec les droits de Bezel.
    def self.check(command : Array(String)) : Nil
      program = command.first
      info = File.info?(program) if program.starts_with?('/')
      unless info && info.type.file? && File::Info.executable?(program)
        raise CommandError.new("command.not_found", program: program)
      end
      return unless problem = Trust.problem(program, info)
      if owner = problem.owner
        raise CommandError.new("command.owner", program: program, owner: owner)
      end
      raise CommandError.new("command.permissions", program: program, mode: problem.mode)
    end

    private def self.feed(pipe : IO, input : String) : Nil
      pipe.print(input)
      pipe.close
    rescue IO::Error
      # Le programme n'a pas tout lu : son code de sortie dira pourquoi.
    end

    private def self.read(pipe : IO) : String
      memory = IO::Memory.new
      IO.copy(pipe, memory, CAPTURE_LIMIT + 1)
      return memory.to_s if memory.size <= CAPTURE_LIMIT
      # Trop long : le programme reçoit SIGPIPE au lieu d'attendre le délai.
      pipe.close
      ""
    rescue IO::Error
      ""
    end

    # Arrête tout le groupe. Rend faux s'il en reste un processus.
    private def self.stop(group : ProcessGroup, linger : Time::Span) : Bool
      group.signal(Signal::TERM)
      return true if group.finished?(GRACE)
      group.signal(Signal::KILL)
      group.finished?(linger)
    end
  end
end
