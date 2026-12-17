require "api-gandi"
require "json"
require "uri"

# API Gandi LiveDNS simulée : rrsets en mémoire, jeton vérifié. Comme
# Gandi, elle rend les valeurs TXT entre guillemets.
class FakeGandi < GandiApi::HttpTransport
  getter rrsets = {} of {String, String, String} => {Int32, Array(String)}
  getter calls = [] of String
  getter seen = [] of String
  property failure : {Int32, String}? = nil
  property delay : Time::Span? = nil
  property on_change : Proc(String, Array(String), Nil)? = nil

  def initialize(@token : String)
  end

  # Valeurs d'un rrset, `@` pour le sommet.
  def values(zone : String, name : String, type = "TXT") : Array(String)
    rrsets[{zone, name, type}]?.try(&.[1]) || [] of String
  end

  def request(method : String, url : String, headers : HTTP::Headers, body : String) : {Int32, String}
    path = URI.parse(url).path.lchop("/v5/livedns")
    @calls << "#{method} #{path}"
    headers.each { |_, list| @seen.concat(list) }
    @seen << url << body
    if failure = @failure
      return failure
    end
    return {401, %({"code":401,"message":"Unauthorized","object":"HTTPUnauthorized"})} unless headers["Authorization"]? == "Bearer #{@token}"
    if method != "GET" && (wait = @delay)
      @delay = nil
      sleep wait
    end
    route(method, path, body)
  end

  private def route(method, path, body) : {Int32, String}
    match = path.match(%r{\A/domains/([^/]+)/records(?:/([^/]+)/([A-Z]+))?\z}) || return {404, %({"message":"route inconnue"})}
    zone = match[1]
    unless name = match[2]?
      return {200, rrsets.select { |key, _| key[0] == zone }.map { |key, value| render(key, value) }.to_json}
    end
    key = {zone, name, match[3]}
    case method
    when "GET"
      rrset = rrsets[key]? || return {404, %({"code":404,"message":"Can't find the DNS record","object":"dns-record"})}
      {200, render(key, rrset).to_json}
    when "PUT"
      data = JSON.parse(body)
      values = data["rrset_values"].as_a.map { |value| normalize(key[2], value.as_s) }
      rrsets[key] = {data["rrset_ttl"].as_i, values}
      changed(key)
      {201, %({"message":"DNS Record Created"})}
    when "DELETE"
      rrsets.delete(key) || return {404, %({"code":404,"message":"Can't find the DNS record"})}
      changed(key)
      {204, ""}
    else
      {405, %({"message":"méthode refusée"})}
    end
  end

  private def render(key, rrset)
    {rrset_name: key[1], rrset_type: key[2], rrset_ttl: rrset[0], rrset_values: rrset[1]}
  end

  private def normalize(type : String, value : String) : String
    type == "TXT" && !value.starts_with?('"') ? %("#{value}") : value
  end

  private def changed(key) : Nil
    fqdn = key[1] == "@" ? key[0] : "#{key[1]}.#{key[0]}"
    @on_change.try &.call(fqdn, values(*key))
  end
end
