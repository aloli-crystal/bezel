require "./spec_helper"
require "./support/fake_authority"

private def with_authority(answer : String -> {Int32, HTTP::Headers, String}, &)
  with_tmpdir do |dir|
    transport = FakeTransport.new(&answer)
    pauses = [] of Time::Span
    store = Bezel::Store.new(dir)
    authority = Bezel::Authority.new(fake_config.accounts["le"], store, Bezel::Vault.new,
      Bezel::Journal.new(quiet: true), transport, ->(delay : Time::Span) { pauses << delay; nil })
    yield authority, transport, pauses, store
  end
end

private def failure(code : String, host = "acme.test")
  raise Acme::Error.new(code, {"host" => host, "reason" => "essai"})
end

describe Bezel::Authority do
  it "insiste un nombre limité de fois après une coupure, en attendant de plus en plus" do
    with_authority(->(_url : String) { failure("connectionFailed") }) do |authority, transport, pauses, store|
      error = expect_raises(Bezel::AcmeError) { authority.register }
      error.key.should eq("acme.connectionFailed")
      transport.requests.size.should eq(Bezel::Authority::DELAYS.size + 1)
      pauses.should eq(Bezel::Authority::DELAYS.to_a)
      authority.ordered?.should be_false
      # La clé est enregistrée avant la première requête.
      store.account_key("le").should_not be_nil
      store.account("le").should be_nil
    end
  end

  it "n'insiste pas sur un certificat refusé au premier contact" do
    with_authority(->(_url : String) { failure("tlsFailure") }) do |authority, transport, pauses|
      expect_raises(Bezel::AcmeError) { authority.register }
      transport.requests.size.should eq(1)
      pauses.should be_empty
    end
  end

  it "respecte un Retry-After court, et n'attend pas un long" do
    with_authority(->(_url : String) { problem_response(503, "serverInternal", "20") }) do |authority, _, pauses|
      expect_raises(Bezel::AcmeError) { authority.register }
      pauses.should eq([20, 20, 20, 30].map(&.seconds))
    end
    with_authority(->(_url : String) { problem_response(503, "serverInternal", "3600") }) do |authority, _, pauses|
      expect_raises(Bezel::AcmeError) { authority.register }.retry_after.should eq(1.hour)
      pauses.should be_empty
    end
  end

  it "ne reprend pas une limite de débit" do
    with_authority(->(_url : String) { problem_response(429, "rateLimited", "5") }) do |authority, transport|
      expect_raises(Bezel::AcmeError) { authority.register }.key.should eq("acme.rateLimited")
      transport.requests.size.should eq(1)
    end
  end

  it "conditions non acceptées : rien n'est créé, le message dit quoi faire" do
    with_tmpdir do |dir|
      transport = FakeTransport.new do |url|
        directory = JSON.parse(DIRECTORY_JSON).as_h.merge({"meta" => JSON.parse(%({"termsOfService": "https://acme.test/cgu"}))})
        {200, HTTP::Headers{"Replay-Nonce" => "bm9uY2U"}, url.ends_with?("directory") ? directory.to_json : ""}
      end
      account = Bezel::Config.parse(%([accounts.le]\ndirectory = "https://acme.test/directory")).accounts["le"]
      authority = Bezel::Authority.new(account, Bezel::Store.new(dir), Bezel::Vault.new, Bezel::Journal.new(quiet: true), transport)
      error = expect_raises(Bezel::AcmeError) { authority.register }
      Bezel::Messages.acme_error("termsNotAgreed", error.params, "fr").should contain("https://acme.test/cgu")
      transport.requests.should eq(["GET https://acme.test/directory"])
    end
  end
end
