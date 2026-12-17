require "api-ovh"
require "digest/sha1"
require "json"
require "uri"

# API OVH simulée : zones DNS en mémoire, signature et horloge vérifiées
# comme chez OVH. Aucune requête ne quitte le processus.
class FakeOvh < OvhApi::HttpTransport
  record Record, id : Int64, zone : String, sub_domain : String, field_type : String, target : String, ttl : Int32

  getter records = [] of Record
  # Requêtes reçues : « MÉTHODE chemin ».
  getter calls = [] of String
  # Valeurs de tous les en-têtes reçus, pour y chercher une fuite.
  getter seen = [] of String
  # Réponse imposée à toute requête signée : {statut, corps}.
  property failure : {Int32, String}? = nil
  # Attente avant de répondre à la prochaine écriture.
  property delay : Time::Span? = nil
  # Décalage de l'horloge d'OVH par rapport à la nôtre.
  property skew = 0_i64
  # OVH rend un TXT entre guillemets.
  property? quote_txt = false
  # Appelé après chaque changement d'un nom : FQDN et valeurs.
  property on_change : Proc(String, Array(String), Nil)? = nil

  def initialize(@secret : String, @consumer : String)
    @next_id = 1_i64
  end

  def add(zone : String, sub_domain : String, field_type : String, target : String) : Nil
    @records << Record.new(@next_id, zone, sub_domain, field_type, target, 0)
    @next_id += 1
  end

  def values(zone : String, sub_domain : String, field_type = "TXT") : Array(String)
    @records.select { |item| item.zone == zone && item.sub_domain == sub_domain && item.field_type == field_type }.map(&.target)
  end

  def request(method : String, url : String, headers : HTTP::Headers, body : String) : {Int32, String}
    uri = URI.parse(url)
    path = uri.path.lchop("/1.0")
    @calls << "#{method} #{path}"
    return {200, (Time.utc.to_unix + @skew).to_s} if path == "/auth/time"
    headers.each { |_, list| @seen.concat(list) }
    @seen << url << body
    if failure = @failure
      return failure
    end
    if error = check_signature(method, url, headers, body)
      return error
    end
    if method != "GET" && (wait = @delay)
      @delay = nil
      sleep wait
    end
    route(method, path, uri.query_params, body)
  end

  private def check_signature(method, url, headers, body) : {Int32, String}?
    timestamp = headers["X-Ovh-Timestamp"]?.try(&.to_i64?)
    return {400, %({"message":"Invalid timestamp"})} unless timestamp && (timestamp - (Time.utc.to_unix + @skew)).abs < 30
    expected = "$1$" + Digest::SHA1.hexdigest([@secret, @consumer, method, url, body, timestamp.to_s].join("+"))
    return {400, %({"message":"Invalid signature","errorCode":"INVALID_SIGNATURE"})} unless headers["X-Ovh-Signature"]? == expected
    return {403, %({"message":"Invalid credential"})} unless headers["X-Ovh-Consumer"]? == @consumer
  end

  private def route(method, path, query, body) : {Int32, String}
    match = path.match(%r{\A/domain/zone/([^/]+)/(record|refresh)(?:/(\d+))?\z}) || return {404, %({"message":"route inconnue"})}
    zone = match[1]
    return {200, "null"} if match[2] == "refresh" && method == "POST"
    if number = match[3]?.try(&.to_i64)
      record = @records.find { |item| item.zone == zone && item.id == number } || return {404, %({"message":"absent"})}
      return {200, render(record)} if method == "GET"
      return delete(record) if method == "DELETE"
    else
      return {200, list(zone, query).to_json} if method == "GET"
      return create(zone, JSON.parse(body)) if method == "POST"
    end
    {405, %({"message":"méthode refusée"})}
  end

  private def list(zone : String, query : URI::Params) : Array(Int64)
    @records.select do |item|
      item.zone == zone && query.fetch("fieldType", item.field_type) == item.field_type &&
        query.fetch("subDomain", item.sub_domain) == item.sub_domain
    end.map(&.id)
  end

  private def render(record : Record) : String
    target = quote_txt? && record.field_type == "TXT" ? %("#{record.target}") : record.target
    {id: record.id, zone: record.zone, subDomain: record.sub_domain, fieldType: record.field_type,
     target: target, ttl: record.ttl}.to_json
  end

  private def create(zone : String, data : JSON::Any) : {Int32, String}
    add(zone, data["subDomain"].as_s, data["fieldType"].as_s, data["target"].as_s)
    changed(zone, data["subDomain"].as_s)
    {200, render(@records.last)}
  end

  private def delete(record : Record) : {Int32, String}
    @records.delete(record)
    changed(record.zone, record.sub_domain)
    {200, "null"}
  end

  private def changed(zone : String, sub_domain : String) : Nil
    @on_change.try &.call(sub_domain.empty? ? zone : "#{sub_domain}.#{zone}", values(zone, sub_domain))
  end
end
