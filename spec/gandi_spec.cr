require "./spec_helper"
require "./support/apis/gandi"

private TOKEN = "jetonGandiPersonnel5T1"
private VAULT = %([gandi]\nGANDI_PAT = "#{TOKEN}"\n)

# *wire* faux : le client n'est pas construit, faute d'identifiant. Sans
# transport simulé, aucun appel n'est fait.
private def with_gandi(content = VAULT, timeout = 5.seconds, wire = true, &)
  with_vault(content) do |coffre|
    provider = Bezel::Provider.build("gandi", coffre.open).as(Bezel::Provider::Gandi)
    fake = FakeGandi.new(TOKEN)
    settings = Bezel::Config::Dns.new("gandi", "gandi", ["example.net"], 0)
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

describe Bezel::Provider::Gandi do
  it "est connu sous le nom gandi, avec la variable de Beryl" do
    provider = Bezel::Provider.all.find! { |item| item.name == "gandi" }
    provider.credentials.map { |item| {item.env, item.secret, item.optional} }.should eq([{"GANDI_PAT", true, false}])
  end

  it "publie les valeurs du wildcard et de l'apex sans perdre l'autre, puis ne retire que les siennes" do
    with_gandi do |_, fake, solver|
      fake.rrsets[{"example.net", "_acme-challenge", "TXT"}] = {1800, [%("autre")]}
      one, two = fake_challenge(1), fake_challenge(2)
      solver.solve([one, two]) do
        fake.values("example.net", "_acme-challenge").should eq([%("autre"), txt(one), txt(two)])
      end.should be_empty
      fake.rrsets[{"example.net", "_acme-challenge", "TXT"}].should eq({1800, [%("autre")]})
    end
  end

  it "ajoute une seconde valeur sans perdre la première, et supprime le rrset devenu vide" do
    with_gandi do |provider, fake|
      provider.add_value!("example.net", "_acme-challenge", "TXT", %("une"))
      provider.add_value!("example.net", "_acme-challenge", "TXT", %("deux"))
      provider.add_value!("example.net", "_acme-challenge", "TXT", "deux")
      fake.values("example.net", "_acme-challenge").should eq([%("une"), %("deux")])
      fake.calls.count(&.starts_with?("PUT")).should eq(2)
      provider.remove_value!("example.net", "_acme-challenge", "TXT", "une")
      fake.values("example.net", "_acme-challenge").should eq([%("deux")])
      provider.remove_value!("example.net", "_acme-challenge", "TXT", %("deux"))
      fake.rrsets.should be_empty
      fake.calls.last.should eq("DELETE /domains/example.net/records/_acme-challenge/TXT")
      provider.remove_value!("example.net", "_acme-challenge", "TXT", %("deux"))
      provider.replace_rrset!("example.net", "_acme-challenge", "TXT", [] of String)
    end
  end

  it "écrit le sommet de la zone sous le nom @" do
    with_gandi do |provider, fake|
      fake.rrsets[{"example.net", "@", "TXT"}] = {300, [%("v=spf1 -all")]}
      provider.add_value!("example.net", "", "TXT", %("x"))
      fake.values("example.net", "@").should eq([%("v=spf1 -all"), %("x")])
      provider.records("example.net", "", "TXT").map(&.name).uniq!.should eq([""])
      provider.records("example.net").size.should eq(2)
    end
  end

  it "refus d'authentification et limite de débit : erreur claire, sans le jeton" do
    [{401, %({"message":"Bearer #{TOKEN} refused"})}, {429, %({"message":"Too many requests for #{TOKEN}","retry_after":2})}].each do |status, body|
      with_gandi do |_, fake, solver|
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

  it "refuse un jeton que l'API ne reconnaît pas" do
    with_gandi do |provider, _|
      provider.client.transport = FakeGandi.new("autre-jeton")
      error = expect_raises(Bezel::ProviderError) { provider.guard { provider.add_value!("example.net", "a", "TXT", "x") } }
      error.localized.should contain("HTTP 401")
    end
  end

  it "n'attend pas sans fin une API muette, et défait l'écriture tardive" do
    with_gandi(timeout: 100.milliseconds) do |_, fake, solver|
      fake.delay = 400.milliseconds
      expect_raises(Bezel::SolverError) { solver.solve([fake_challenge]) { fail "validation" } }
        .key.should eq("solver.provider_timeout")
      sleep 600.milliseconds
      fake.calls.count(&.starts_with?("PUT")).should eq(1)
      fake.rrsets.should be_empty
    end
  end

  it "n'envoie le jeton que dans l'en-tête d'authentification, et ne le montre nulle part" do
    with_gandi do |provider, fake|
      provider.add_value!("example.net", "_acme-challenge", "TXT", "x")
      fake.seen.should contain("Bearer #{TOKEN}")
      fake.seen.count(&.includes?(TOKEN)).should eq(fake.calls.size)
      "#{provider.inspect} #{provider} #{provider.pretty_inspect}".should_not contain(TOKEN)
    end
  end

  it "un jeton absent arrête tout avant d'appeler l'API" do
    with_gandi("", wire: false) do |_, _, solver|
      error = expect_raises(Bezel::VaultError) { solver.solve([fake_challenge]) { fail "validation" } }
      error.params["variable"].should eq("GANDI_PAT")
    end
  end
end
