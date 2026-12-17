require "./spec_helper"
require "./support/apis/hetzner"

private TOKEN = "jetonHetznerCloud8W6"
private VAULT = %([hetzner]\nHCLOUD_TOKEN = "#{TOKEN}"\n)
private KEY   = {"example.net", "_acme-challenge", "TXT"}

# *wire* faux : le client n'est pas construit, faute d'identifiant. Sans
# transport simulé, aucun appel n'est fait.
private def with_hetzner(content = VAULT, timeout = 5.seconds, wire = true, &)
  with_vault(content) do |coffre|
    provider = Bezel::Provider.build("hetzner", coffre.open).as(Bezel::Provider::Hetzner)
    provider.poll_interval = 10.milliseconds
    provider.lock_delay = 10.milliseconds
    fake = FakeHetzner.new(TOKEN)
    settings = Bezel::Config::Dns.new("hetzner", "hetzner", ["example.net"], 0)
    solver = Bezel::Solvers::DnsProvider.new(settings, provider, {} of String => String, timeout)
    provider.client.transport = fake if wire
    yield provider, fake, solver
  end
end

private def txt(challenge : Bezel::Solver::Challenge) : String
  %("#{Bezel::Solvers::Dns01.txt_value(challenge.key_authorization)}")
end

private def visible(error : Exception) : String
  [error.message, error.inspect_with_backtrace, error.as?(Bezel::Error).try(&.localized)].join('\n')
end

describe Bezel::Provider::Hetzner do
  it "est connu sous le nom hetzner, avec la variable HCLOUD_TOKEN" do
    provider = Bezel::Provider.all.find! { |item| item.name == "hetzner" }
    provider.display_name.should eq("Hetzner Cloud DNS")
    provider.credentials.map { |item| {item.env, item.secret, item.optional} }.should eq([{"HCLOUD_TOKEN", true, false}])
  end

  it "ajoute et retire les valeurs du wildcard et de l'apex par des actions atomiques, en attendant chacune" do
    with_hetzner do |_, fake, solver|
      fake.rrsets[KEY] = {600, [%("autre")]}
      one, two = fake_challenge(1), fake_challenge(2)
      solver.solve([one, two]) do
        fake.values(*KEY).should eq([%("autre"), txt(one), txt(two)])
      end.should be_empty
      fake.rrsets[KEY].should eq({600, [%("autre")]})
      writes = fake.calls.select(&.starts_with?("POST"))
      writes.map(&.split('/').last).should eq(%w[add_records add_records remove_records remove_records])
      fake.calls.count(&.starts_with?("GET /zones/actions/")).should eq(8)
    end
  end

  it "crée le rrset absent, et l'API le supprime quand il devient vide" do
    with_hetzner do |provider, fake|
      fake.running_polls = 0
      provider.add_value!("example.net", "_acme-challenge", "TXT", %("une"))
      provider.add_value!("example.net", "_acme-challenge", "TXT", "deux")
      provider.add_value!("example.net", "_acme-challenge", "TXT", %("deux"))
      fake.values(*KEY).should eq([%("une"), %("deux")])
      provider.remove_value!("example.net", "_acme-challenge", "TXT", "une")
      provider.remove_value!("example.net", "_acme-challenge", "TXT", "absente")
      fake.values(*KEY).should eq([%("deux")])
      provider.remove_value!("example.net", "_acme-challenge", "TXT", %("deux"))
      fake.rrsets.should be_empty
    end
  end

  it "retire une valeur sous la forme exacte que l'API a gardée" do
    with_hetzner do |provider, fake|
      fake.rrsets[KEY] = {nil, [%("a" "b"), %("ab")]}
      provider.remove_value!("example.net", "_acme-challenge", "TXT", %("ab"))
      fake.rrsets.should be_empty
    end
  end

  it "écrit le sommet sous le nom @, et lit toutes les pages" do
    with_hetzner do |provider, fake|
      fake.page_size = 1
      fake.rrsets[{"example.net", "@", "TXT"}] = {nil, [%("v=spf1 -all")]}
      fake.rrsets[{"example.net", "www", "A"}] = {nil, ["192.0.2.1"]}
      provider.add_value!("example.net", "", "TXT", %("x"))
      fake.values("example.net", "@").should eq([%("v=spf1 -all"), %("x")])
      provider.records("example.net").size.should eq(3)
      provider.records("example.net", "", "TXT").map(&.name).uniq!.should eq([""])
    end
  end

  it "remplace un rrset, et change son TTL s'il est demandé" do
    with_hetzner do |provider, fake|
      provider.replace_rrset!("example.net", "www", "TXT", [%("a")], 300)
      fake.rrsets[{"example.net", "www", "TXT"}].should eq({300, [%("a")]})
      provider.replace_rrset!("example.net", "www", "TXT", [%("b"), "c"], 900)
      fake.rrsets[{"example.net", "www", "TXT"}].should eq({900, [%("b"), %("c")]})
      provider.replace_rrset!("example.net", "www", "TXT", [%("b")])
      fake.calls.count(&.ends_with?("change_ttl")).should eq(1)
      provider.replace_rrset!("example.net", "www", "TXT", [] of String)
      fake.rrsets.should be_empty
    end
  end

  it "relance une écriture refusée par le verrou de la zone (423), puis abandonne" do
    with_hetzner do |provider, fake|
      fake.locked = 2
      provider.add_value!("example.net", "_acme-challenge", "TXT", "x")
      fake.values(*KEY).should eq([%("x")])
      fake.locked = 100
      error = expect_raises(Bezel::ProviderError) do
        provider.guard { provider.add_value!("example.net", "_acme-challenge", "TXT", "y") }
      end
      error.localized.should contain("423")
      fake.calls.count(&.ends_with?("add_records")).should eq(3 + Bezel::Provider::Hetzner::LOCK_ATTEMPTS)
    end
  end

  it "signale une action en échec" do
    with_hetzner do |provider, fake|
      fake.failing_actions = true
      error = expect_raises(Bezel::ProviderError) do
        provider.guard { provider.add_value!("example.net", "_acme-challenge", "TXT", "x") }
      end
      error.localized.should contain("action_failed")
    end
  end

  it "refus d'authentification et limite de débit : erreur claire, sans le jeton" do
    [{401, %({"error":{"code":"unauthorized","message":"token #{TOKEN} invalid"}})},
     {429, %({"error":{"code":"rate_limit_exceeded","message":"limit for #{TOKEN}"}})}].each do |status, body|
      with_hetzner do |_, fake, solver|
        fake.failure = {status, body}
        texts = [] of String
        solver.report = ->(error : Bezel::Error) { texts << visible(error); nil }
        error = expect_raises(Bezel::ProviderError) { solver.solve([fake_challenge]) { fail "validation" } }
        error.localized.should contain("HTTP #{status}")
        texts << visible(error)
        texts.join.should_not contain(TOKEN)
      end
    end
  end

  it "n'attend pas sans fin une API muette, et défait l'écriture tardive" do
    with_hetzner(timeout: 100.milliseconds) do |_, fake, solver|
      fake.delay = 400.milliseconds
      expect_raises(Bezel::SolverError) { solver.solve([fake_challenge]) { fail "validation" } }
        .key.should eq("solver.provider_timeout")
      sleep 700.milliseconds
      fake.calls.count(&.ends_with?("add_records")).should eq(1)
      fake.rrsets.should be_empty
    end
  end

  it "n'envoie le jeton que dans l'en-tête d'authentification, et ne le montre nulle part" do
    with_hetzner do |provider, fake|
      provider.add_value!("example.net", "_acme-challenge", "TXT", "x")
      fake.seen.should contain("Bearer #{TOKEN}")
      fake.seen.count(&.includes?(TOKEN)).should eq(fake.calls.size)
      "#{provider.inspect} #{provider} #{provider.pretty_inspect} #{provider.client.inspect}".should_not contain(TOKEN)
    end
  end

  it "un jeton absent arrête tout avant d'appeler l'API" do
    with_hetzner("", wire: false) do |_, _, solver|
      error = expect_raises(Bezel::VaultError) { solver.solve([fake_challenge]) { fail "validation" } }
      error.params["variable"].should eq("HCLOUD_TOKEN")
    end
  end
end
