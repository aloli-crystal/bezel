require "api-hetzner"
require "json"
require "uri"

# API Hetzner Cloud simulée, pour le DNS : rrsets en mémoire, actions
# asynchrones, verrou de zone, pagination. Les valeurs TXT y sont gardées
# telles qu'écrites, et un enregistrement se retire par sa valeur exacte.
class FakeHetzner < HetznerApi::Cloud::HttpTransport
  alias Key = {String, String, String}

  getter rrsets = {} of Key => {Int32?, Array(String)}
  getter calls = [] of String
  getter seen = [] of String
  property failure : {Int32, String}? = nil
  property delay : Time::Span? = nil
  # Lectures d'une action avant qu'elle ne réussisse.
  property running_polls = 1
  # Écritures refusées par un verrou (HTTP 423) avant d'être acceptées.
  property locked = 0
  # Les actions échouent.
  property? failing_actions = false
  # Éléments par page des listes, pour vérifier la pagination.
  property page_size = 50
  property on_change : Proc(String, Array(String), Nil)? = nil

  @actions = {} of Int64 => Int32

  def initialize(@token : String)
    @next_action = 1_i64
  end

  def values(zone : String, name : String, type = "TXT") : Array(String)
    rrsets[{zone, name, type}]?.try(&.[1]) || [] of String
  end

  def request(method : String, url : String, headers : HTTP::Headers, body : String) : HetznerApi::Cloud::Response
    uri = URI.parse(url)
    path = uri.path.lchop("/v1")
    @calls << "#{method} #{path}"
    headers.each { |_, list| @seen.concat(list) }
    @seen << url << body
    if failure = @failure
      return HetznerApi::Cloud::Response.new(failure[0], failure[1], HTTP::Headers{"RateLimit-Remaining" => "0"})
    end
    return error(401, "unauthorized", "unable to authenticate") unless headers["Authorization"]? == "Bearer #{@token}"
    if method == "POST" && (wait = @delay)
      @delay = nil
      sleep wait
    end
    route(method, path, uri.query_params, body)
  end

  private def route(method, path, query, body) : HetznerApi::Cloud::Response
    if match = path.match(%r{\A/zones/actions/(\d+)\z})
      return poll(match[1].to_i64)
    end
    match = path.match(%r{\A/zones/([^/]+)/rrsets(?:/([^/]+)/([A-Z]+)(?:/actions/([a-z_]+))?)?\z}) ||
            return error(404, "not_found", "route inconnue")
    zone, name, type, action = match[1], match[2]?, match[3]?, match[4]?
    return list(zone, query) if method == "GET" && name.nil?
    return create(zone, JSON.parse(body)) if method == "POST" && name.nil?
    key = {zone, name.to_s, type.to_s}
    return get(key) if method == "GET" && action.nil?
    return error(405, "method_not_allowed", "méthode refusée") unless method == "POST" && action
    if @locked > 0
      @locked -= 1
      return error(423, "locked", "zone verrouillée par une autre action")
    end
    act(key, action, JSON.parse(body))
  end

  private def list(zone : String, query : URI::Params) : HetznerApi::Cloud::Response
    items = rrsets.select do |key, _|
      key[0] == zone && query.fetch("name", key[1]) == key[1] && query.fetch("type", key[2]) == key[2]
    end.map { |key, rrset| render(key, rrset) }
    page = query.fetch("page", "1").to_i
    slice = items[(page - 1) * @page_size, @page_size]? || [] of JSON::Any
    next_page = page * @page_size < items.size ? page + 1 : nil
    json({rrsets: slice, meta: {pagination: {page: page, per_page: @page_size, next_page: next_page}}})
  end

  private def get(key : Key) : HetznerApi::Cloud::Response
    rrset = rrsets[key]? || return error(404, "not_found", "rrset introuvable")
    json({rrset: render(key, rrset)})
  end

  private def create(zone : String, data : JSON::Any) : HetznerApi::Cloud::Response
    key = {zone, data["name"].as_s, data["type"].as_s}
    return error(409, "uniqueness_error", "rrset déjà présent") if rrsets.has_key?(key)
    rrsets[key] = {data["ttl"]?.try(&.as_i?), values_of(data)}
    changed(key)
    json({rrset: render(key, rrsets[key]), action: action("create_rrset")})
  end

  private def act(key : Key, name : String, data : JSON::Any) : HetznerApi::Cloud::Response
    current = rrsets[key]?
    case name
    when "add_records"
      ttl, values = current || {data["ttl"]?.try(&.as_i?), [] of String}
      rrsets[key] = {ttl, values + values_of(data).reject { |value| values.includes?(value) }}
    when "remove_records"
      return error(404, "not_found", "rrset introuvable") unless current
      left = current[1] - values_of(data)
      left.empty? ? rrsets.delete(key) : (rrsets[key] = {current[0], left})
    when "set_records"
      return error(404, "not_found", "rrset introuvable") unless current
      rrsets[key] = {current[0], values_of(data)}
    when "change_ttl"
      return error(404, "not_found", "rrset introuvable") unless current
      rrsets[key] = {data["ttl"].as_i?, current[1]}
    else
      return error(404, "not_found", "action inconnue")
    end
    changed(key)
    json({action: action(name)})
  end

  private def poll(id : Int64) : HetznerApi::Cloud::Response
    left = @actions[id]? || return error(404, "not_found", "action introuvable")
    @actions[id] = left - 1
    return json({action: {id: id, command: "rrset", status: "running", error: nil}}) if left > 0
    if failing_actions?
      return json({action: {id: id, command: "rrset", status: "error", error: {code: "action_failed", message: "refus simulé"}}})
    end
    json({action: {id: id, command: "rrset", status: "success", error: nil}})
  end

  private def action(command : String)
    id = @next_action
    @next_action += 1
    @actions[id] = @running_polls
    {id: id, command: command, status: @running_polls > 0 ? "running" : "success", error: nil}
  end

  private def values_of(data : JSON::Any) : Array(String)
    data["records"].as_a.map(&.["value"].as_s)
  end

  private def render(key : Key, rrset) : JSON::Any
    JSON.parse({id: "#{key[1]}/#{key[2]}", name: key[1], type: key[2], ttl: rrset[0], zone: 42,
                records: rrset[1].map { |value| {value: value, comment: nil} }}.to_json)
  end

  private def json(data) : HetznerApi::Cloud::Response
    HetznerApi::Cloud::Response.new(200, data.to_json, HTTP::Headers.new)
  end

  private def error(status : Int32, code : String, message : String) : HetznerApi::Cloud::Response
    HetznerApi::Cloud::Response.new(status, {error: {code: code, message: message}}.to_json, HTTP::Headers.new)
  end

  private def changed(key : Key) : Nil
    fqdn = key[1] == "@" ? key[0] : "#{key[1]}.#{key[0]}"
    @on_change.try &.call(fqdn, values(*key))
  end
end
