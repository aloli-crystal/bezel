require "./spec_helper"
require "./support/providers/memory"

private SECRET = "jetonSecretDuFournisseur"

# Valeurs calculées à part, avec `openssl dgst -sha256` puis base64url.
private KEY_AUTHORIZATION = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
private TXT_VALUE         = "ZTRx1Ckl1-tM05o5zaizTTA0yUy5AGereMgSNWC6Ll8"

private def settings(propagation = 0, zones = ["example.net", "sub.example.net"])
  Bezel::Config::Dns.new("memoire", "memory", zones, propagation)
end

private def with_solver(settings = settings(), aliases = {} of String => String, content = %(MEMORY_TOKEN = "#{SECRET}"), timeout = 5.seconds, &)
  with_vault(content) do |coffre|
    provider = Bezel::Provider.build("memory", coffre.open).as(Bezel::Provider::Memory)
    yield Bezel::Solvers::DnsProvider.new(settings, provider, aliases, timeout), provider
  end
end

private def txt(challenge : Bezel::Solver::Challenge) : String
  %("#{Bezel::Solvers::Dns01.txt_value(challenge.key_authorization)}")
end

describe Bezel::Solvers::DnsProvider do
  it "calcule la valeur du TXT selon la RFC 8555" do
    Bezel::Solvers::Dns01.txt_value(KEY_AUTHORIZATION).should eq(TXT_VALUE)
  end

  it "publie les deux valeurs d'un wildcard et de son domaine, et garde celle d'un autre" do
    with_solver do |solver, provider|
      key = {"example.net", "_acme-challenge", "TXT"}
      rrsets = provider.client.rrsets
      rrsets[key] = [%("autre")]
      one, two = fake_challenge(1), fake_challenge(2)
      solver.solve([one, two]) do
        rrsets[key].should eq([%("autre"), txt(one), txt(two)])
      end.should be_empty
      rrsets[key].should eq([%("autre")])
    end
  end

  it "publie la zone après chaque écriture, et n'attend la propagation qu'une fois" do
    with_solver(settings(propagation: 1)) do |solver, provider|
      elapsed = Time.measure { solver.solve([fake_challenge(1), fake_challenge(2)]) { } }
      elapsed.should be > 1.second
      elapsed.should be < 1.9.seconds
      calls = provider.client.calls
      calls.count("publish example.net").should eq(4)
      calls.last.should eq("publish example.net")
    end
  end

  it "choisit la zone la plus précise, et suit un alias" do
    with_solver(aliases: {"example.com" => "validation.sub.example.net"}) do |solver, provider|
      names = ["a.example.net", "sub.example.net", "b.sub.example.net", "example.com"]
      challenges = names.map_with_index { |name, index| fake_challenge(index, name) }
      solver.solve(challenges) do
        provider.client.rrsets.keys.should eq([
          {"example.net", "_acme-challenge.a", "TXT"},
          {"sub.example.net", "_acme-challenge", "TXT"},
          {"sub.example.net", "_acme-challenge.b", "TXT"},
          {"sub.example.net", "_acme-challenge.validation", "TXT"},
        ])
      end
      provider.client.rrsets.should be_empty
    end
  end

  it "refuse un domaine hors des zones, ou invalide" do
    with_solver do |solver, provider|
      {"example.com" => "solver.outside_zones", "*.example.net" => "solver.invalid_domain", "a b" => "solver.invalid_domain"}.each do |domain, key|
        solver.report = ->(_error : Bezel::Error) { nil }
        expect_raises(Bezel::SolverError) { solver.solve([fake_challenge(1, domain)]) { } }.key.should eq(key)
      end
      provider.client.calls.should be_empty
    end
  end

  it "un identifiant absent arrête tout avant d'écrire, sans nettoyage inutile" do
    with_solver(content: "") do |solver, _|
      reported = 0
      solver.report = ->(_error : Bezel::Error) { reported += 1; nil }
      expect_raises(Bezel::VaultError) { solver.solve([fake_challenge]) { fail "validation" } }
      reported.should eq(0)
    end
  end

  it "ne montre aucun secret quand l'API échoue, même par une erreur imprévue" do
    [MemoryApi::Error.new("clé #{SECRET}"), IO::Error.new("GET /?token=#{SECRET}")].each do |failure|
      with_solver do |solver, provider|
        provider.client.failure = failure
        texts = [] of String
        solver.report = ->(error : Bezel::Error) { texts << error.localized; nil }
        error = expect_raises(Bezel::ProviderError) { solver.solve([fake_challenge]) { } }
        texts << error.localized << error.inspect_with_backtrace
        texts.size.should eq(3)
        texts.join.should_not contain(SECRET)
      end
    end
  end

  it "n'attend pas sans fin un fournisseur muet, et défait une écriture tardive" do
    with_solver(timeout: 100.milliseconds) do |solver, provider|
      provider.client.delay = 400.milliseconds
      elapsed = Time.measure do
        expect_raises(Bezel::SolverError) { solver.solve([fake_challenge]) { fail "validation" } }
          .key.should eq("solver.provider_timeout")
      end
      elapsed.should be < 300.milliseconds
      sleep 500.milliseconds
      provider.client.calls.should contain("put example.net _acme-challenge TXT 1")
      provider.client.rrsets.should be_empty
    end
  end

  it "retire la valeur même si l'autorité refuse la validation" do
    with_solver do |solver, provider|
      expect_raises(Exception, "refus") { solver.solve([fake_challenge]) { raise "refus" } }
      provider.client.rrsets.should be_empty
    end
  end
end
