require "../config"
require "../local_addresses"
require "../runner"
require "../solver"
require "./standalone/server"

module Bezel::Solvers
  # HTTP-01 (RFC 8555, section 8.3) par un petit serveur HTTP tenu par Bezel.
  #
  # Si la configuration donne `stop_command` et `start_command`, le service
  # qui tient le port est arrêté avant, puis toujours relancé, même si l'arrêt
  # ou l'émission a échoué. Le serveur de Bezel s'arrête quand la dernière
  # preuve est retirée.
  #
  # Relancer trop tôt est le piège : le service échoue si le port est encore
  # tenu, et le site reste arrêté jusqu'à ce que quelqu'un s'en aperçoive.
  # Bezel vérifie donc que le port est libre, relance, vérifie que le service
  # répond comme avant, recommence au besoin, et signale tout échec.
  #
  # Une commande d'arrêt trop longue est l'autre piège : elle couperait le
  # service après sa relance. Bezel l'arrête avec tout ce qu'elle a lancé, ou
  # attend sa fin si elle a d'autres droits (`sudo`).
  class Standalone < Solver
    PATH_PREFIX = "/.well-known/acme-challenge/"

    # Essais de `start_command`.
    private ATTEMPTS = 3

    # Attente de la fin d'une commande d'arrêt que Bezel ne peut pas tuer.
    LINGER = 10.minutes

    # Adresses qui désignent toutes celles de la machine.
    private ANY = {"0.0.0.0", "::"}

    @responses = {} of String => String
    @server : Server? = nil
    @opened = false
    # Adresses où le service répondait avant son arrêt.
    @served = [] of String
    # Vrai si la commande d'arrêt a dépassé son délai : elle peut encore agir.
    @overrun = false

    # *pause* sépare deux essais ; *patience* est l'attente maximale d'un
    # changement d'état du port ; *timeout* et *linger* bornent les commandes.
    def initialize(@settings : Config::Standalone, @pause : Time::Span = 1.second,
                   @patience : Time::Span = 10.seconds, @timeout : Time::Span = Runner::DEFAULT_TIMEOUT,
                   @linger : Time::Span = LINGER)
    end

    def present(domain : String, token : String, key_authorization : String) : Nil
      check_token(token)
      open
      @responses[token] = key_authorization
    end

    def cleanup(domain : String, token : String, key_authorization : String) : Nil
      @responses.delete(token)
      finish if @responses.empty?
    end

    # Découvrir après l'arrêt du service que sa relance est impossible serait
    # trop tard.
    protected def prepare : Nil
      {@settings.stop_command, @settings.start_command}.each { |command| Runner.check(command) if command }
    end

    protected def finish : Nil
      return unless @opened
      @opened = false
      @responses.clear
      @server.try(&.close)
      @server = nil
      restart
    end

    private def open : Nil
      return if @opened
      prepare
      # Un port interdit ne le sera pas moins une fois le service arrêté :
      # autant ne pas l'arrêter.
      @settings.addresses.each { |address| check_bindable(address) }
      @opened = true
      begin
        serve(stop_service)
      rescue ex
        # Le service ne doit pas attendre `cleanup` pour revenir.
        begin
          finish
        rescue error : Error
          tell(report, error)
        end
        raise ex
      end
    end

    private def serve(failure : Error?) : Nil
      server = Server.new { |context| respond(context) }
      @settings.addresses.each { |address| bind(server, address, failure) }
      @server = server
      server.listen
    end

    # Arrête le service. Un échec n'est pas définitif : `service … onestop`
    # échoue quand le service est déjà arrêté. C'est le port qui décide.
    private def stop_service : Error?
      return unless command = @settings.stop_command
      addresses = (@settings.addresses.reject(&.in?(ANY)) + LocalAddresses.all).uniq
      @served = addresses.select { |address| listening?(address) }
      if @served.empty?
        tell(warn, SolverError.new("solver.nothing_listening", port: @settings.port))
      end
      Runner.run(command, timeout: @timeout, linger: @linger)
      check_stopped
      nil
    rescue ex : CommandError
      @overrun = ex.key.in?("command.timeout", "command.still_running")
      ex
    end

    # Un service qui n'écoute que sur une adresse n'empêche pas Bezel d'écouter
    # sur toutes, mais c'est lui qui recevrait la validation.
    private def check_stopped : Nil
      remaining = @served
      wait_until(@patience) { (remaining = remaining.select { |address| listening?(address) }).empty? }
      return if remaining.empty?
      tell(warn, SolverError.new("solver.still_listening", port: @settings.port, addresses: remaining.join(", ")))
    end

    private def bind(server : Server, address : String, failure : Error?) : Nil
      error = nil
      free = wait_until(@settings.stop_command ? @patience : Time::Span.zero) do
        server.bind(address, @settings.port)
        true
      rescue ex : Socket::Error
        error = ex
        ex.os_error != Errno::EADDRINUSE ? break : false
      end
      return if free
      server.close
      raise failure if failure
      port_error(address, error)
    end

    private def check_bindable(address : String) : Nil
      TCPServer.new(address, @settings.port).close
    rescue ex : Socket::Error
      port_error(address, ex) unless ex.os_error == Errno::EADDRINUSE && @settings.stop_command
    end

    private def port_error(address : String, error : Socket::Error?) : NoReturn
      raise SolverError.new("solver.port_unavailable", address: address, port: @settings.port,
        reason: error.try(&.os_error).try(&.message))
    end

    # Relance le service, une fois le port libre.
    private def restart : Nil
      return unless command = @settings.start_command
      wait_until(@patience) { @settings.addresses.all? { |address| free?(address) } }
      ATTEMPTS.times do |attempt|
        sleep @pause * attempt
        return if start(command) && steady?
      end
      raise SolverError.new("solver.service_down", command: command.join(' '))
    end

    # Vrai si le service est revenu : il répond là où il répondait, ou, s'il
    # ne répondait nulle part, sa commande a réussi.
    private def start(command : Array(String)) : Bool
      begin
        Runner.run(command)
        succeeded = true
      rescue
        # Quelle que soit l'erreur, les essais suivants comptent davantage.
        succeeded = false
      end
      return succeeded if @served.empty?
      # Après un échec, pas la peine d'attendre : il répond déjà ou non.
      wait_until(succeeded ? @patience : Time::Span.zero) { @served.all? { |address| listening?(address) } }
    end

    # Après un arrêt qui a dépassé son délai, vérifie que le service tient.
    private def steady? : Bool
      return true unless @overrun
      sleep @pause * 5
      @served.all? { |address| listening?(address) }
    end

    # Un manque de descripteurs, par exemple, ne dit rien du port.
    private def free?(address : String) : Bool
      TCPServer.new(address, @settings.port).close
      true
    rescue ex : Socket::Error
      ex.os_error.in?(Errno::EACCES, Errno::EADDRNOTAVAIL)
    end

    # `remote_address` échoue si la connexion n'est pas établie : avec Crystal
    # 1.19 sur BSD, une connexion refusée passe pour réussie.
    private def listening?(address : String) : Bool
      socket = TCPSocket.new(address, @settings.port, connect_timeout: 2.seconds)
      begin
        socket.remote_address
      ensure
        socket.close
      end
      true
    rescue IO::Error
      false
    end

    # Essaie le bloc jusqu'à ce qu'il rende vrai, ou que *limit* soit passé.
    private def wait_until(limit : Time::Span, & : -> Bool) : Bool
      interval = {@pause, 250.milliseconds}.min
      waited = Time::Span.zero
      loop do
        return true if yield
        return false if waited >= limit
        sleep interval
        waited += interval
      end
      false
    end

    # Ne répond qu'au jeton attendu. La connexion est fermée à chaque
    # réponse : aucune ne doit retarder la libération du port.
    private def respond(context : HTTP::Server::Context) : Nil
      response = context.response
      response.headers["Connection"] = "close"
      path = context.request.path
      body = @responses[path.lchop(PATH_PREFIX)]? if path.starts_with?(PATH_PREFIX)
      unless body && context.request.method.in?("GET", "HEAD")
        response.status = HTTP::Status::NOT_FOUND
        return
      end
      response.content_type = "application/octet-stream"
      response.content_length = body.bytesize
      response.print(body) if context.request.method == "GET"
    end
  end
end
