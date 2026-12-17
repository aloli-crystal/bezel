require "api-gandi"
require "./http"

# DNS de Gandi, par l'API LiveDNS v5 (shard `api-gandi`).
#
# LiveDNS ne sait que remplacer un rrset entier (`PUT`) : ajouter ou retirer
# une valeur lit le rrset puis le réécrit avec les autres valeurs (versions
# par défaut de `add_value!` et `remove_value!`). Un rrset devenu vide est
# supprimé. Gandi publie de lui-même : `refresh_zone!` reste sans effet.
#
# Points d'accès appelés : `GET`, `PUT` et `DELETE` sur
# `/v5/livedns/domains/<zone>/records/<nom>/<type>`. Le jeton d'accès
# personnel n'a besoin que de la permission de gérer la configuration
# technique des domaines, sur les domaines concernés.
class Bezel::Provider::Gandi < Bezel::Provider::Base
  include Dns

  provider :gandi, Messages.t("provider.gandi.name")
  api_error GandiApi::ApiError
  client(GandiApi::Client) { GandiApi::Client.new(token: credential(:token), transport: Transport.new) }
  credential :token, env: "GANDI_PAT", secret: true,
    help: Messages.t("provider.gandi.token")
  help_url "https://admin.gandi.net/organizations/"

  # Transport du shard, avec les délais et la vérification de `Http`.
  class Transport < GandiApi::HttpTransport
    def request(method : String, url : String, headers : HTTP::Headers, body : String) : {Int32, String}
      status, text, _ = Http.exec(method, url, headers, body)
      {status, text}
    end
  end

  # Le sommet de la zone s'appelle `@` chez Gandi.
  def records(zone : String, name : String? = nil, type : String? = nil) : Array(DnsEntry)
    livedns = client.livedns
    rrsets = name && type ? [livedns.get_record(zone, name, type)].compact : livedns.list_records(zone)
    rrsets.flat_map do |rrset|
      entry_name = rrset.name == "@" ? "" : rrset.name
      next [] of DnsEntry if name && entry_name.compare(name, case_insensitive: true) != 0
      next [] of DnsEntry if type && rrset.type != type
      rrset.values.map { |value| DnsEntry.new(entry_name, rrset.type, value, rrset.ttl) }
    end
  end

  # `PUT` du rrset entier, ou `DELETE` s'il n'a plus de valeur. Un rrset
  # déjà absent n'est pas une erreur.
  def replace_rrset!(zone : String, name : String, type : String,
                     values : Array(String), ttl : Int32? = nil) : Nil
    if values.empty?
      begin
        client.livedns.delete_record(zone, name, type)
      rescue GandiApi::NotFound
      end
    else
      client.livedns.ensure_record(zone, type, name, values, ttl || GandiApi::Endpoints::LiveDns::DEFAULT_TTL)
    end
  end
end
