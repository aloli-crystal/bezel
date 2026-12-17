require "../../../src/bezel"

# « API » factice : des rrsets en mémoire, et un journal des appels.
class MemoryApi
  class Error < Exception
  end

  getter token : String
  getter calls = [] of String
  getter rrsets = {} of {String, String, String} => Array(String)
  property failure : Exception? = nil
  # Attente avant de répondre à la prochaine écriture.
  property delay : Time::Span? = nil

  def initialize(@token : String)
  end

  def list(zone : String) : Hash({String, String, String}, Array(String))
    call("list #{zone}")
    rrsets.select { |key, _| key[0] == zone }
  end

  def put(zone : String, name : String, type : String, values : Array(String)) : Nil
    if delay = @delay
      @delay = nil
      sleep delay
    end
    call("put #{zone} #{name} #{type} #{values.size}")
    values.empty? ? rrsets.delete({zone, name, type}) : (rrsets[{zone, name, type}] = values)
  end

  def publish(zone : String) : Nil
    call("publish #{zone}")
  end

  private def call(name : String) : Nil
    failure.try { |error| raise error }
    calls << name
  end
end

# Fournisseur en mémoire, réservé aux specs. Il ne se trouve que dans les
# programmes qui chargent ce fichier.
class Bezel::Provider::Memory < Bezel::Provider::Base
  include Dns

  provider :memory, "Fournisseur en mémoire"
  api_error MemoryApi::Error
  client(MemoryApi) { MemoryApi.new(credential(:token)) }
  credential :token, env: "MEMORY_TOKEN", secret: true, help: "Jeton factice"
  credential :endpoint, env: "MEMORY_ENDPOINT", default: "memoire", help: "Point d'accès"
  credential :note, env: "MEMORY_NOTE", optional: true, help: "Note"
  help_url "https://memory.example.org/"

  def records(zone : String, name : String? = nil, type : String? = nil) : Array(DnsEntry)
    client.list(zone).flat_map do |(_, entry_name, entry_type), values|
      values.map { |value| DnsEntry.new(entry_name, entry_type, value, 300) }
    end
  end

  def replace_rrset!(zone : String, name : String, type : String, values : Array(String), ttl : Int32? = nil) : Nil
    client.put(zone, name, type, values)
  end

  def refresh_zone!(zone : String) : Nil
    client.publish(zone)
  end
end

# Fournisseur à deux secrets, dont l'un est le début de l'autre.
class Bezel::Provider::Pair < Bezel::Provider::Base
  include Dns

  provider :pair, "Deux secrets"
  credential :short, env: "PAIR_SHORT", secret: true, help: "Court"
  credential :long, env: "PAIR_LONG", secret: true, help: "Long"

  def records(zone : String, name : String? = nil, type : String? = nil) : Array(DnsEntry)
    [] of DnsEntry
  end

  def replace_rrset!(zone : String, name : String, type : String, values : Array(String), ttl : Int32? = nil) : Nil
  end
end
