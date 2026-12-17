require "./spec_helper"
require "./support/apis/ovh"

private APP_KEY  = "cleApplicationOvh7Q2"
private SECRET   = "secretApplicationOvh9Z4"
private CONSUMER = "cleConsommateurOvh3K8"

private VAULT = <<-TOML
  [ovh]
  OVH_APPLICATION_KEY = "#{APP_KEY}"
  OVH_APPLICATION_SECRET = "#{SECRET}"
  OVH_CONSUMER_KEY = "#{CONSUMER}"
  TOML

private def without_consumer : String
  VAULT.lines.reject(&.starts_with?("OVH_CONSUMER_KEY")).join('\n')
end

# *wire* faux : le client n'est pas construit, faute d'identifiants. Sans
# transport simulé, aucun appel n'est fait.
private def with_ovh(content = VAULT, timeout = 5.seconds, wire = true, &)
  with_vault(content) do |coffre|
    provider = Bezel::Provider.build("ovh", coffre.open).as(Bezel::Provider::Ovh)
    fake = FakeOvh.new(SECRET, CONSUMER)
    settings = Bezel::Config::Dns.new("ovh", "ovh", ["example.net"], 0)
    solver = Bezel::Solvers::DnsProvider.new(settings, provider, {} of String => String, timeout)
    provider.client.transport = fake if wire
    yield provider, fake, solver
  end
end

private def txt(challenge : Bezel::Solver::Challenge) : String
  Bezel::Solvers::Dns01.txt_value(challenge.key_authorization)
end

# Textes visibles d'une erreur : message affiché, journal, trace.
private def visible(error : Exception) : String
  [error.message, error.inspect_with_backtrace, error.as?(Bezel::Error).try(&.localized)].join('\n')
end

private def leaks?(text : String) : Bool
  {APP_KEY, SECRET, CONSUMER}.any? { |secret| text.includes?(secret) }
end

describe Bezel::Provider::Ovh do
  it "est connu sous le nom ovh, avec les variables de Beryl" do
    provider = Bezel::Provider.all.find! { |item| item.name == "ovh" }
    provider.credentials.map { |item| {item.env, item.secret, item.default} }.should eq([
      {"OVH_APPLICATION_KEY", true, nil}, {"OVH_APPLICATION_SECRET", true, nil},
      {"OVH_CONSUMER_KEY", true, nil}, {"OVH_ENDPOINT", false, "eu"},
    ])
    provider.help_url.should_not be_nil
  end

  it "comprend les points d'entrée de Beryl et d'acme.sh" do
    {"eu" => :eu, "ca" => :ca, "ovh-eu" => :eu, "kimsufi_eu" => :kimsufi_eu, "kimsufi-ca" => :kimsufi_ca,
     " US " => :us}.each do |text, symbol|
      Bezel::Provider::Ovh.endpoint(text).should eq(symbol)
    end
    error = expect_raises(Bezel::ProviderError) { Bezel::Provider::Ovh.endpoint("mars") }
    error.key.should eq("provider.ovh.unknown_endpoint")
    with_ovh(VAULT + %(\nOVH_ENDPOINT = "mars"), wire: false) do |provider|
      expect_raises(Bezel::ProviderError) { provider.check_credentials }
    end
  end

  it "publie les valeurs du wildcard et de l'apex, garde les autres, puis ne retire que les siennes" do
    with_ovh do |_, fake, solver|
      fake.add("example.net", "_acme-challenge", "TXT", "autre")
      fake.add("example.net", "_acme-challenge", "A", "192.0.2.1")
      fake.add("example.net", "", "TXT", "v=spf1 -all")
      one, two = fake_challenge(1), fake_challenge(2)
      solver.solve([one, two]) do
        fake.values("example.net", "_acme-challenge").should eq(["autre", txt(one), txt(two)])
      end.should be_empty
      fake.values("example.net", "_acme-challenge").should eq(["autre"])
      fake.values("example.net", "_acme-challenge", "A").should eq(["192.0.2.1"])
      fake.values("example.net", "").should eq(["v=spf1 -all"])
      writes = fake.calls.reject(&.starts_with?("GET"))
      writes.count(&.starts_with?("POST /domain/zone/example.net/record")).should eq(2)
      writes.count(&.starts_with?("DELETE")).should eq(2)
      writes.count("POST /domain/zone/example.net/refresh").should eq(4)
      writes.last.should eq("POST /domain/zone/example.net/refresh")
    end
  end

  it "retrouve une valeur rendue entre guillemets, et ne retire que celle-là" do
    with_ovh do |provider, fake|
      fake.quote_txt = true
      provider.add_value!("example.net", "_acme-challenge", "TXT", %("une"))
      provider.add_value!("example.net", "_acme-challenge", "TXT", %("deux"))
      provider.add_value!("example.net", "_acme-challenge", "TXT", "deux")
      fake.values("example.net", "_acme-challenge").should eq(["une", "deux"])
      provider.remove_value!("example.net", "_acme-challenge", "TXT", "une")
      provider.remove_value!("example.net", "_acme-challenge", "TXT", "un")
      fake.values("example.net", "_acme-challenge").should eq(["deux"])
      provider.records("example.net", "_acme-challenge", "TXT").map(&.value).should eq([%("deux")])
    end
  end

  it "remplace un rrset : supprime les valeurs en trop et les doublons, crée les manquantes" do
    with_ovh do |provider, fake|
      %w[a b b c].each { |value| fake.add("example.net", "www", "TXT", value) }
      provider.replace_rrset!("example.net", "www", "TXT", [%("b"), %("d")])
      fake.values("example.net", "www").should eq(["b", "d"])
      provider.replace_rrset!("example.net", "www", "TXT", [] of String)
      fake.values("example.net", "www").should be_empty
    end
  end

  it "signe avec l'heure d'OVH, même quand l'horloge locale dérive" do
    with_ovh do |provider, fake|
      fake.skew = 3_600
      provider.add_value!("example.net", "_acme-challenge", "TXT", "x")
      provider.remove_value!("example.net", "_acme-challenge", "TXT", "x")
      fake.values("example.net", "_acme-challenge").should be_empty
      fake.calls.count("GET /auth/time").should eq(1)
    end
  end

  it "refus d'authentification et limite de débit : erreur claire, sans identifiant" do
    echo = %({"errorCode":"INVALID_CREDENTIAL","message":"key #{APP_KEY} consumer #{CONSUMER} secret #{SECRET}"})
    [{403, echo}, {429, %({"message":"Too many requests #{CONSUMER}","retryAfter":30})}].each do |status, body|
      with_ovh do |_, fake, solver|
        fake.failure = {status, body}
        texts = [] of String
        solver.report = ->(error : Bezel::Error) { texts << visible(error); nil }
        error = expect_raises(Bezel::ProviderError) { solver.solve([fake_challenge]) { fail "validation" } }
        error.key.should eq("provider.api_error")
        error.localized.should contain("HTTP #{status}")
        texts << visible(error)
        leaks?(texts.join).should be_false
      end
    end
  end

  it "n'attend pas sans fin une API muette, et défait l'écriture tardive" do
    with_ovh(timeout: 100.milliseconds) do |_, fake, solver|
      fake.delay = 400.milliseconds
      expect_raises(Bezel::SolverError) { solver.solve([fake_challenge]) { fail "validation" } }
        .key.should eq("solver.provider_timeout")
      sleep 600.milliseconds
      fake.calls.should contain("POST /domain/zone/example.net/record")
      fake.values("example.net", "_acme-challenge").should be_empty
    end
  end

  it "n'envoie les identifiants que dans les en-têtes signés, et ne les montre nulle part" do
    with_ovh do |provider, fake|
      provider.add_value!("example.net", "_acme-challenge", "TXT", "x")
      fake.seen.should contain(APP_KEY)
      fake.seen.should contain(CONSUMER)
      fake.seen.none?(&.includes?(SECRET)).should be_true
      leaks?("#{provider.inspect} #{provider} #{provider.pretty_inspect}").should be_false
    end
  end

  it "un identifiant absent arrête tout avant d'appeler l'API" do
    with_ovh(without_consumer, wire: false) do |_, fake, solver|
      error = expect_raises(Bezel::VaultError) { solver.solve([fake_challenge]) { fail "validation" } }
      error.params["variable"].should eq("OVH_CONSUMER_KEY")
      fake.calls.should be_empty
    end
  end

  it "`check` et la simulation signalent un identifiant absent du coffre" do
    with_vault(without_consumer) do |coffre, dir|
      path = File.join(dir, "bezel.toml")
      File.write(path, <<-TOML)
        version = 1
        [vault]
        file = "#{coffre.file}"
        identity = "#{coffre.identity}"
        age = "#{coffre.program}"
        [accounts.le]
        directory = "https://acme.example.org/directory"
        accept_terms = true
        [solvers.ovh]
        type = "dns"
        provider = "ovh"
        zones = ["example.net"]
        [[certificates]]
        domains = ["example.net", "*.example.net"]
        account = "le"
        solver = "ovh"
        TOML
      state = File.join(dir, "state")
      code, _, err_text = Program.cli.run(["check", "-c", path, "-s", state])
      code.should eq(1)
      err_text.should contain("OVH_CONSUMER_KEY")
      code, _, err_text = Program.cli.run(["renew", "-c", path, "-s", state])
      code.should eq(1)
      err_text.should contain("OVH_CONSUMER_KEY")

      coffre.encrypt(VAULT)
      code, out_text, _ = Program.cli.run(["check", "-c", path, "-s", state])
      code.should eq(0)
      out_text.should contain("ovh : identifiants présents dans le coffre")
    end
  end
end

describe Bezel::Provider::Http do
  it "refuse une adresse qui n'est pas en HTTPS" do
    expect_raises(Bezel::ProviderError) do
      Bezel::Provider::Http.exec("GET", "http://127.0.0.1:1/", HTTP::Headers.new, "")
    end.key.should eq("provider.not_https")
  end

  it "abandonne un serveur qui accepte la connexion puis se tait" do
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    clients = [] of TCPSocket
    spawn do
      while client = server.accept?
        clients << client
      end
    end
    begin
      elapsed = Time.measure do
        expect_raises(IO::Error) do
          Bezel::Provider::Http.exec("GET", "https://127.0.0.1:#{port}/", HTTP::Headers.new, "",
            read_timeout: 200.milliseconds)
        end
      end
      elapsed.should be < 2.seconds
    ensure
      server.close
      clients.each(&.close)
    end
  end
end
