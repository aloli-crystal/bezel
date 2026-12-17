# Transport factice : une réponse, ou une erreur, décidée par le bloc.
class FakeTransport < Acme::HttpTransport
  getter requests = [] of String

  def initialize(&@answer : String -> {Int32, HTTP::Headers, String})
  end

  def request(method : String, url : String, headers : HTTP::Headers, body : String) : {Int32, HTTP::Headers, String}
    @requests << "#{method} #{url}"
    @answer.call(url)
  end
end

DIRECTORY_JSON = %w[newNonce newAccount newOrder].to_h { |name| {name, "https://acme.test/#{name}"} }.to_json

def problem_response(status : Int32, code : String, retry_after : String? = nil) : {Int32, HTTP::Headers, String}
  headers = HTTP::Headers{"Replay-Nonce" => "bm9uY2U"}
  headers["Retry-After"] = retry_after if retry_after
  {status, headers, {type: "urn:ietf:params:acme:error:#{code}", detail: "essai"}.to_json}
end

def fake_config(domains = ["example.net"], extra = "", webroot = "/nonexistent") : Bezel::Config
  Bezel::Config.parse(<<-TOML)
    [accounts.le]
    directory = "https://acme.test/directory"
    accept_terms = true
    [solvers.web]
    type = "webroot"
    webroot = "#{webroot}"
    [[certificates]]
    domains = #{domains.inspect}
    account = "le"
    solver = "web"
    #{extra}
    TOML
end
