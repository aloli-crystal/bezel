require "http/server"
require "../../solver"

module Bezel::Solvers
  class Standalone < Solver
    # Serveur HTTP ouvert à tout Internet le temps d'une validation.
    #
    # `HTTP::Server` n'a ni délai ni limite de connexions, et laisse ouvertes
    # celles qu'il a acceptées. Elles suffiraient à épuiser les descripteurs du
    # processus, donc à empêcher la relance du service.
    private class Server
      # Connexions simultanées. Au-delà, la plus ancienne est fermée : une
      # nouvelle peut être celle de l'autorité.
      MAX_CLIENTS = 64

      private TIMEOUT = 5.seconds
      private PAUSE   = 50.milliseconds

      @listeners = [] of TCPServer
      @clients = [] of TCPSocket
      @closed = false

      def initialize(&@handler : HTTP::Server::Context ->)
      end

      def bind(address : String, port : Int32) : Nil
        @listeners << TCPServer.new(address, port)
      end

      def listen : Nil
        @listeners.each { |listener| spawn { accept(listener) } }
        Fiber.yield
      end

      # Ferme tout, connexions en cours comprises.
      def close : Nil
        @closed = true
        @listeners.each(&.close)
        @clients.dup.each { |client| drop(client) }
      end

      private def accept(listener : TCPServer) : Nil
        until @closed
          begin
            client = listener.accept? || return
            drop(@clients.first) if @clients.size >= MAX_CLIENTS
            @clients << client
            # Cette forme évalue `client` tout de suite : un bloc verrait la
            # connexion acceptée suivante.
            spawn serve(client)
          rescue IO::Error
            # Plus de descripteur, par exemple.
            return if @closed
            @clients.first?.try { |oldest| drop(oldest) }
            sleep PAUSE
          end
        end
      end

      private def serve(client : TCPSocket) : Nil
        client.read_timeout = TIMEOUT
        client.write_timeout = TIMEOUT
        HTTP::Server::RequestProcessor.new(@handler).process(client, client)
      rescue IO::Error
        # Connexion coupée : rien à faire.
      ensure
        drop(client)
      end

      private def drop(client : TCPSocket) : Nil
        @clients.delete(client)
        client.close
      rescue IO::Error
      end
    end
  end
end
