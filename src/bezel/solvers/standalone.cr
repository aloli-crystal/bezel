require "http/server"
require "../config"
require "../runner"
require "../solver"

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
  class Standalone < Solver
    PATH_PREFIX = "/.well-known/acme-challenge/"

    # Essais de `start_command`.
    private ATTEMPTS = 3

    # Adresse à contacter pour savoir si un service écoute sur toutes.
    private LOOPBACK = {"0.0.0.0" => "127.0.0.1", "::" => "::1"}

    @responses = {} of String => String
    @server : HTTP::Server? = nil
    @opened = false
    # Adresses où le service répondait avant son arrêt.
    @served = [] of String

    # *pause* sépare deux essais ; *patience* est l'attente maximale d'un
    # changement d'état du port.
    def initialize(@settings : Config::Standalone, @pause : Time::Span = 1.second,
                   @patience : Time::Span = 10.seconds)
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
          report.call(error)
        end
        raise ex
      end
    end

    private def serve(failure : Error?) : Nil
      server = HTTP::Server.new { |context| respond(context) }
      @settings.addresses.each { |address| bind(server, address, failure) }
      @server = server
      spawn { server.listen }
      Fiber.yield
    end

    # Arrête le service. Un échec n'est pas définitif : `service … onestop`
    # échoue quand le service est déjà arrêté. C'est le port qui décide.
    private def stop_service : Error?
      return unless command = @settings.stop_command
      @served = @settings.addresses.select { |address| listening?(address) }
      Runner.run(command)
      nil
    rescue ex : CommandError
      ex
    end

    private def bind(server : HTTP::Server, address : String, failure : Error?) : Nil
      error = nil
      free = wait_until(@settings.stop_command ? @patience : Time::Span.zero) do
        server.bind_tcp(address, @settings.port)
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
        return if start(command)
      end
      raise SolverError.new("solver.service_down", command: command.join(' '))
    end

    # Vrai si le service est revenu : il répond là où il répondait, ou, s'il
    # ne répondait nulle part, sa commande a réussi.
    private def start(command : Array(String)) : Bool
      begin
        Runner.run(command)
        succeeded = true
      rescue CommandError
        succeeded = false
      end
      return succeeded if @served.empty?
      # Après un échec, pas la peine d'attendre : il répond déjà ou non.
      wait_until(succeeded ? @patience : Time::Span.zero) { @served.all? { |address| listening?(address) } }
    end

    private def free?(address : String) : Bool
      TCPServer.new(address, @settings.port).close
      true
    rescue ex : Socket::Error
      ex.os_error != Errno::EADDRINUSE
    end

    # `remote_address` échoue si la connexion n'est pas établie : avec Crystal
    # 1.19 sur BSD, une connexion refusée passe pour réussie.
    private def listening?(address : String) : Bool
      socket = TCPSocket.new(LOOPBACK[address]? || address, @settings.port, connect_timeout: 2.seconds)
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
