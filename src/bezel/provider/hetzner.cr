require "api-hetzner"
require "./http"

# DNS de Hetzner, par l'API Hetzner Cloud (shard `api-hetzner`, client
# `HetznerApi::Cloud::Client`). L'ancienne console DNS n'est pas prise en
# charge.
#
# L'API sait ajouter et retirer des valeurs d'un rrset de façon atomique
# (actions `add_records` et `remove_records`) : `add_value!` et
# `remove_value!` les utilisent, sans réécrire les autres valeurs. Chaque
# écriture rend une action asynchrone, attendue jusqu'à sa fin. Une action
# refusée parce qu'une autre est en cours sur la zone (HTTP 423, `locked`)
# est relancée un peu plus tard.
#
# Un jeton Hetzner Cloud vaut pour tout un projet, en lecture seule ou en
# lecture et écriture : il ne peut pas être limité à une zone.
class Bezel::Provider::Hetzner < Bezel::Provider::Base
  include Dns

  provider :hetzner, Messages.t("provider.hetzner.name")
  api_error HetznerApi::Error
  client(HetznerApi::Cloud::Client) do
    HetznerApi::Cloud::Client.new(token: credential(:token), transport: Transport.new)
  end
  credential :token, env: "HCLOUD_TOKEN", secret: true,
    help: Messages.t("provider.hetzner.token")
  help_url "https://console.hetzner.com/"

  # Essais d'une écriture refusée par un verrou de la zone.
  LOCK_ATTEMPTS = 6

  # Intervalle entre deux lectures de l'état d'une action.
  property poll_interval : Time::Span = 1.second

  # Attente avant de relancer une écriture refusée par un verrou, doublée à
  # chaque essai.
  property lock_delay : Time::Span = 1.second

  # Transport du shard, avec les délais et la vérification de `Http`.
  class Transport < HetznerApi::Cloud::HttpTransport
    def request(method : String, url : String, headers : HTTP::Headers, body : String) : HetznerApi::Cloud::Response
      status, text, response_headers = Http.exec(method, url, headers, body)
      HetznerApi::Cloud::Response.new(status, text, response_headers)
    end
  end

  # Le sommet de la zone s'appelle `@` chez Hetzner.
  def records(zone : String, name : String? = nil, type : String? = nil) : Array(DnsEntry)
    client.rrsets.list(zone, name: name.try { |item| api_name(item) }, type: type).flat_map do |rrset|
      entry_name = rrset.name == "@" ? "" : rrset.name
      next [] of DnsEntry if name && entry_name.compare(name, case_insensitive: true) != 0
      next [] of DnsEntry if type && rrset.type != type
      rrset.values.map { |value| DnsEntry.new(entry_name, rrset.type, value, rrset.ttl) }
    end
  end

  # Crée le rrset, ou remplace ses valeurs ; une liste vide retire toutes
  # ses valeurs, et l'API supprime alors le rrset. *ttl* est appliqué s'il
  # diffère.
  def replace_rrset!(zone : String, name : String, type : String,
                     values : Array(String), ttl : Int32? = nil) : Nil
    current = rrset(zone, name, type)
    if values.empty?
      return if current.empty?
      return write { client.rrsets.remove_records(zone, api_name(name), type, current.map(&.value)) }
    end
    records = values.map { |value| api_value(type, value) }
    if current.empty?
      write { client.rrsets.create(zone, api_name(name), type, records, ttl)[1] }
      return
    end
    write { client.rrsets.set_records(zone, api_name(name), type, records) }
    write { client.rrsets.change_ttl(zone, api_name(name), type, ttl) } if ttl && ttl != current.first.ttl
  end

  # Une action `add_records`, qui garde les autres valeurs et crée le rrset
  # s'il n'existe pas.
  def add_value!(zone : String, name : String, type : String, value : String) : Nil
    return if rrset(zone, name, type).any?(&.same_value?(value))
    write { client.rrsets.add_records(zone, api_name(name), type, [api_value(type, value)]) }
  end

  # Une action `remove_records`, avec la valeur telle que l'API l'a rendue :
  # elle désigne un enregistrement par sa valeur exacte.
  def remove_value!(zone : String, name : String, type : String, value : String) : Nil
    stored = rrset(zone, name, type).select(&.same_value?(value)).map(&.value)
    return if stored.empty?
    begin
      write { client.rrsets.remove_records(zone, api_name(name), type, stored) }
    rescue HetznerApi::NotFound
      # Le rrset a disparu entre la lecture et l'écriture : rien à retirer.
    end
  end

  # Lance une écriture et attend la fin de son action. Une zone verrouillée
  # par une autre action est réessayée.
  private def write(& : -> HetznerApi::Cloud::Endpoints::Action) : Nil
    delay = lock_delay
    attempt = 1
    action = loop do
      break yield
    rescue ex : HetznerApi::ApiError
      raise ex unless ex.http_status == 423 && attempt < LOCK_ATTEMPTS
      sleep delay
      delay *= 2
      attempt += 1
    end
    client.actions.wait(action, interval: poll_interval)
  end

  private def api_name(name : String) : String
    name.empty? ? "@" : name.downcase
  end

  # Un TXT entre guillemets, en chaînes de 255 octets au plus, comme l'API
  # l'attend.
  private def api_value(type : String, value : String) : String
    type == "TXT" ? HetznerApi::Cloud.txt_value(DnsEntry.unquote(value)) : value
  end
end
