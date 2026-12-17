require "http/client"
require "uri"
require "../error"

module Bezel::Provider
  # Requêtes HTTP des fournisseurs intégrés : HTTPS seulement, certificat du
  # serveur vérifié, délais de connexion et de lecture, réponse de taille
  # bornée. Chaque fournisseur l'enveloppe dans le transport de son shard :
  # les transports par défaut de certains shards n'ont pas de délai.
  #
  # Rien n'est journalisé : les en-têtes portent les identifiants.
  module Http
    CONNECT_TIMEOUT = 10.seconds
    READ_TIMEOUT    = 30.seconds

    # Taille maximale d'une réponse lue.
    MAX_BODY = 4 << 20

    # Effectue une requête et rend {statut, corps, en-têtes}. Les erreurs du
    # réseau (`IO::Error`, `Socket::Error`, `OpenSSL::Error`) sont transmises
    # telles quelles : après une écriture, on ignore alors si elle a eu lieu.
    def self.exec(method : String, url : String, headers : HTTP::Headers, body : String,
                  connect_timeout : Time::Span = CONNECT_TIMEOUT,
                  read_timeout : Time::Span = READ_TIMEOUT) : {Int32, String, HTTP::Headers}
      uri = URI.parse(url)
      # Le contexte TLS par défaut vérifie le certificat et le nom du serveur.
      raise ProviderError.new("provider.not_https", host: uri.host || "?") unless uri.scheme == "https" && uri.host
      client = HTTP::Client.new(uri)
      begin
        client.connect_timeout = connect_timeout
        client.read_timeout = read_timeout
        client.write_timeout = read_timeout
        client.exec(method, uri.request_target, headers, body.empty? ? nil : body) do |response|
          {response.status_code, read(response.body_io?), response.headers}
        end
      ensure
        client.close
      end
    end

    private def self.read(io : IO?) : String
      return "" unless io
      buffer = IO::Memory.new
      IO.copy(io, buffer, MAX_BODY + 1)
      raise ProviderError.new("provider.response_too_large", size: MAX_BODY) if buffer.size > MAX_BODY
      buffer.to_s
    end
  end
end
