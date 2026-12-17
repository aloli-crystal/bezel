require "api-ovh"
require "./http"

# DNS d'OVHcloud, par l'API v1 (shard `api-ovh`).
#
# OVH garde un enregistrement par valeur : ajouter une valeur crée un
# enregistrement, sans toucher aux autres, et retirer une valeur supprime les
# seuls enregistrements qui la portent. Une modification n'est publiée qu'au
# rafraîchissement de la zone, que le solveur demande après chaque écriture.
#
# Points d'accès appelés, et règles d'accès minimales de la clé
# consommateur pour une zone :
#
# * `GET /domain/zone/<zone>/record*` : liste et détail des enregistrements ;
# * `POST /domain/zone/<zone>/record` : création ;
# * `DELETE /domain/zone/<zone>/record/*` : suppression ;
# * `POST /domain/zone/<zone>/refresh` : publication.
#
# `GET /auth/time` (heure d'OVH, pour la signature) n'en demande aucune.
class Bezel::Provider::Ovh < Bezel::Provider::Base
  include Dns

  provider :ovh, "OVHcloud"
  api_error OvhApi::Error
  client(OvhApi::Client) do
    OvhApi::Client.new(
      application_key: credential(:application_key),
      application_secret: credential(:application_secret),
      consumer_key: credential(:consumer_key),
      endpoint: Ovh.endpoint(credential(:endpoint)),
      transport: Transport.new,
    )
  end
  credential :application_key, env: "OVH_APPLICATION_KEY", secret: true,
    help: Messages.t("provider.ovh.application_key")
  credential :application_secret, env: "OVH_APPLICATION_SECRET", secret: true,
    help: Messages.t("provider.ovh.application_secret")
  credential :consumer_key, env: "OVH_CONSUMER_KEY", secret: true,
    help: Messages.t("provider.ovh.consumer_key")
  credential :endpoint, env: "OVH_ENDPOINT", default: "eu",
    help: Messages.t("provider.ovh.endpoint", known: Ovh.endpoints.join(", "))
  help_url "https://eu.api.ovh.com/createToken/"

  # Transport du shard, avec les délais et la vérification de `Http`.
  class Transport < OvhApi::HttpTransport
    def request(method : String, url : String, headers : HTTP::Headers, body : String) : {Int32, String}
      status, text, _ = Http.exec(method, url, headers, body)
      {status, text}
    end
  end

  # Points d'entrée connus, sous les noms de Beryl (`eu`, `kimsufi_eu`…).
  def self.endpoints : Array(String)
    OvhApi::ENDPOINTS.keys.map(&.to_s)
  end

  # Point d'entrée désigné par *text*. Les noms d'`acme.sh` (`ovh-eu`,
  # `kimsufi-eu`) sont admis aussi.
  def self.endpoint(text : String) : Symbol
    key = text.strip.downcase.lchop("ovh-").tr("-", "_")
    OvhApi::ENDPOINTS.keys.find { |symbol| symbol.to_s == key } ||
      raise ProviderError.new("provider.ovh.unknown_endpoint", endpoint: text, known: endpoints.join(", "))
  end

  # Le point d'entrée se vérifie aussi sans appeler l'API.
  def check_credentials : Nil
    super
    Ovh.endpoint(credential(:endpoint))
  end

  # Un appel par enregistrement : l'API liste des identifiants. Le filtre
  # par nom est refait ici, car un `subDomain` vide n'en est pas un chez OVH.
  def records(zone : String, name : String? = nil, type : String? = nil) : Array(DnsEntry)
    domains = client.domains
    domains.records(zone, field_type: type, sub_domain: name.presence).compact_map do |id|
      record = domains.record(zone, id)
      next if name && record.sub_domain.compare(name, case_insensitive: true) != 0
      next if type && record.field_type != type
      DnsEntry.new(record.sub_domain, record.field_type, record.target, record.ttl.zero? ? nil : record.ttl)
    end
  end

  # Supprime les enregistrements dont la valeur n'est pas dans *values*, et
  # crée les manquants. *ttl* ne vaut que pour ceux créés.
  def replace_rrset!(zone : String, name : String, type : String,
                     values : Array(String), ttl : Int32? = nil) : Nil
    kept = [] of DnsEntry
    each_record(zone, name, type) do |id, entry|
      if values.any? { |value| entry.same_value?(value) } && kept.none?(&.same_value?(entry.value))
        kept << entry
      else
        client.domains.delete_record(zone, id)
      end
    end
    values.each do |value|
      next if kept.any?(&.same_value?(value))
      client.domains.create_record(zone, type, name, target(type, value), ttl: ttl)
      kept << DnsEntry.new(name, type, value)
    end
  end

  # Une création, qui ne touche pas aux autres enregistrements du nom.
  def add_value!(zone : String, name : String, type : String, value : String) : Nil
    return if rrset(zone, name, type).any?(&.same_value?(value))
    client.domains.create_record(zone, type, name, target(type, value))
  end

  # Supprime les seuls enregistrements qui portent *value*.
  def remove_value!(zone : String, name : String, type : String, value : String) : Nil
    each_record(zone, name, type) do |id, entry|
      client.domains.delete_record(zone, id) if entry.same_value?(value)
    end
  end

  def refresh_zone!(zone : String) : Nil
    client.domains.refresh(zone)
  end

  # Enregistrements du rrset, avec leur identifiant.
  private def each_record(zone : String, name : String, type : String, & : Int64, DnsEntry ->) : Nil
    domains = client.domains
    domains.records(zone, field_type: type, sub_domain: name.presence).each do |id|
      record = domains.record(zone, id)
      next unless record.field_type == type && record.sub_domain.compare(name, case_insensitive: true).zero?
      yield id, DnsEntry.new(record.sub_domain, record.field_type, record.target)
    end
  end

  # OVH reçoit un TXT sans guillemets, comme l'écrivent `acme.sh` et lego.
  private def target(type : String, value : String) : String
    type == "TXT" ? DnsEntry.unquote(value) : value
  end
end
