require "./spec_helper"
require "./support/certificate"
require "./support/fake_authority"

private NOW = Time.utc(2026, 12, 17, 12)

private def description(domains = ["example.net"], from = NOW - 10.days, to = NOW + 80.days, account = "le",
                        directory = "https://acme.test/directory") : Bezel::Store::CertificateRecord
  Bezel::Store::CertificateRecord.new(domains, account, directory, from, to)
end

private def save(store : Bezel::Store, record : Bezel::Store::CertificateRecord) : Bezel::Store::Certificate
  store.save_certificate(record, fake_pem("CERTIFICATE", 1), fake_pem("PRIVATE KEY", 1))
end

private def kind(record : Bezel::Store::CertificateRecord, config = fake_config) : String
  with_tmpdir do |dir|
    store = Bezel::Store.new(dir)
    save(store, record)
    return Bezel::Situation.new(config.certificates.first, store, NOW).kind.to_s
  end
  ""
end

private def failure(retry_at : Time?, imposed = false, domains = ["example.net"], count = 1) : Bezel::Store::Failure
  Bezel::Store::Failure.new(NOW, "acme.rateLimited", {} of String => String, count, retry_at, imposed, domains,
    "https://acme.test/directory")
end

# Renouvellement face à un transport factice, sans attente.
private def renewal(store : Bezel::Store, transport : Acme::HttpTransport, errors : IO, output = IO::Memory.new,
                    explicit = false, force = false) : Bezel::Renewal
  journal = Bezel::Journal.new(false, nil, output, errors)
  vault = Bezel::Vault.new
  Bezel::Renewal.new(store, vault, journal, explicit, force) do |account|
    Bezel::Authority.new(account, store, vault, journal, transport, ->(_delay : Time::Span) { })
  end
end

private def no_network : FakeTransport
  FakeTransport.new { |_url| raise "aucune requête n'était attendue" }
end

describe Bezel::Situation do
  it "compare le certificat présent à la configuration" do
    with_tmpdir do |dir|
      Bezel::Situation.new(fake_config.certificates.first, Bezel::Store.new(dir)).kind.absent?.should be_true
      Dir.children(dir).should be_empty
    end
    kind(description).should eq("Valid")
    kind(description(to: NOW + 30.days)).should eq("Valid")
    kind(description(to: NOW + 30.days - 1.second)).should eq("Due")
    kind(description(to: NOW)).should eq("Expired")
    kind(description(account: "autre")).should eq("Changed")
    kind(description(directory: "https://autre.test/directory")).should eq("Changed")
    kind(description(["example.net", "a.example.net"])).should eq("Changed")
    kind(description(["example.net", "b.example.net", "a.example.net"]),
      fake_config(["example.net", "a.example.net", "b.example.net"])).should eq("Valid")
  end

  it "un certificat de courte durée n'est pas redemandé à chaque exécution" do
    kind(description(from: NOW - 1.day, to: NOW + 5.days)).should eq("Valid")
    kind(description(from: NOW - 5.days, to: NOW + 1.day)).should eq("Due")
  end

  it "reporte selon la date notée, l'origine du délai et la demande" do
    with_tmpdir do |dir|
      store = Bezel::Store.new(dir)
      certificate = fake_config.certificates.first
      situation = ->(failure : Bezel::Store::Failure) do
        store.save_status("example.net", Bezel::Store::Status.new(nil, failure))
        Bezel::Situation.new(certificate, store, NOW)
      end
      situation.call(failure(nil)).postponed_until(false).should be_nil
      situation.call(failure(NOW - 1.second)).postponed_until(false).should be_nil
      situation.call(failure(NOW + 1.hour)).postponed_until(false).should eq(NOW + 1.hour)
      situation.call(failure(NOW + 1.hour)).postponed_until(true).should be_nil
      situation.call(failure(NOW + 1.hour, imposed: true)).postponed_until(true).should eq(NOW + 1.hour)
      # La liste des domaines a changé : l'ancien échec ne compte plus.
      situation.call(failure(NOW + 1.hour, domains: ["example.net", "a.example.net"])).postponed_until(false).should be_nil
    end
  end
end

describe Bezel::Renewal do
  it "respecte le délai d'une limite de débit, même pour une demande explicite" do
    with_tmpdir do |dir|
      store = Bezel::Store.new(dir)
      errors = IO::Memory.new
      limited = FakeTransport.new { |_url| problem_response(429, "rateLimited", "7200") }
      renewal(store, limited, errors, explicit: true).run(fake_config.certificates).failed?.should be_true
      last = store.status("example.net").failure.should_not be_nil
      last.imposed?.should be_true
      (last.retry_at.should_not(be_nil) - last.at).should eq(2.hours)

      [true, false].each do |explicit|
        renewal(store, no_network, errors, explicit: explicit).run(fake_config.certificates).failed?.should be_true
      end
      renewal(store, limited, errors, force: true).run(fake_config.certificates)
      limited.requests.size.should eq(2)
      store.status("example.net").failure.should_not(be_nil).count.should eq(2)
    end
  end

  it "un réseau en panne ne retarde pas l'exécution suivante" do
    with_tmpdir do |dir|
      store = Bezel::Store.new(dir)
      cut = FakeTransport.new { |_url| raise Acme::Error.new("connectionFailed", {"host" => "acme.test", "reason" => "x"}) }
      renewal(store, cut, IO::Memory.new).run(fake_config.certificates).failed?.should be_true
      store.status("example.net").failure.should_not(be_nil).retry_at.should be_nil
    end
  end

  it "déploie un certificat resté en attente, même quand le renouvellement échoue" do
    with_tmpdir do |dir|
      store = Bezel::Store.new(dir)
      script = write_script(File.join(dir, "reload"), %(echo "$BEZEL_FULLCHAIN" >> "#{dir}/log"))
      config = fake_config(extra: %(reload = ["#{script}"]))
      save(store, description(to: Time.utc + 5.days, from: Time.utc - 85.days))
      cut = FakeTransport.new { |_url| raise Acme::Error.new("connectionFailed", {"host" => "acme.test", "reason" => "x"}) }
      renewal(store, cut, IO::Memory.new).run(config.certificates).failed?.should be_true
      File.read_lines(File.join(dir, "log")).should eq([File.join(dir, "bezel/certs/example.net/current/fullchain.pem")])
    end
  end

  it "post_hook suit un pre_hook en échec, et rien n'est demandé" do
    with_tmpdir do |dir|
      script = write_script(File.join(dir, "hook"), %(echo $1 >> "#{dir}/log"; test $1 = post))
      config = fake_config(extra: %(pre_hook = ["#{script}", "pre"]\npost_hook = ["#{script}", "post"]))
      transport = no_network
      renewal(Bezel::Store.new(dir), transport, IO::Memory.new).run(config.certificates).failed?.should be_true
      transport.requests.should be_empty
      File.read_lines(File.join(dir, "log")).should eq(%w[pre post])
    end
  end

  it "la simulation n'écrit rien, ne contacte personne et ne lance rien" do
    with_tmpdir do |dir|
      script = write_script(File.join(dir, "hook"), %(touch "#{dir}/lance"))
      state = File.join(dir, "state")
      config = fake_config(extra: %(pre_hook = ["#{script}", "un mot"]\nreload = ["#{script}"]))
      output = IO::Memory.new
      renewal(Bezel::Store.new(state), no_network, IO::Memory.new, output).preview(config.certificates).done?.should be_true
      output.to_s.should contain("pre_hook")
      output.to_s.should contain("'un mot'")
      Dir.children(dir).should eq(["hook"])
    end
  end

  it "une exécution qui ne rend pas le verrou est une erreur, dite une fois" do
    with_tmpdir do |dir|
      store = Bezel::Store.new(dir)
      errors = IO::Memory.new
      journal = Bezel::Journal.new(false, nil, IO::Memory.new, errors)
      vault = Bezel::Vault.new
      waiting = Bezel::Renewal.new(Bezel::Store.new(dir), vault, journal, lock_wait: Time::Span.zero) do |account|
        Bezel::Authority.new(account, store, vault, journal, no_network)
      end
      certificates = fake_config.certificates * 3
      store.lock { waiting.run(certificates).failed?.should be_true }
      errors.to_s.lines.size.should eq(1)
    end
  end
end

describe Bezel::Journal do
  it "écrit une clé et des paramètres, sans ligne forgée, et se tait sur demande" do
    with_tmpdir do |dir|
      path = File.join(dir, "log")
      output, errors = IO::Memory.new, IO::Memory.new
      journal = Bezel::Journal.new(true, path, output, errors)
      journal.info("journal.deployed", name: "a\nb")
      journal.error(Bezel::Error.new("renewal.undeployed"), "example.net")
      output.to_s.should be_empty
      errors.to_s.should contain("example.net")
      lines = File.read_lines(path)
      lines.size.should eq(2)
      lines[0].should end_with(%q(Z info journal.deployed name="a\nb"))
      lines[1].should end_with(%(Z error renewal.undeployed name="example.net"))
      File.info(path).permissions.value.should eq(0o640)
    end
  end

  it "un journal inutilisable est signalé une fois" do
    errors = IO::Memory.new
    journal = Bezel::Journal.new(true, "/nonexistent/log", IO::Memory.new, errors)
    2.times { journal.info("journal.deployed", name: "x") }
    errors.to_s.lines.size.should eq(1)
  end
end

describe Bezel::Inventory do
  it "réunit la configuration et le disque, et signale un état illisible" do
    with_tmpdir do |dir|
      store = Bezel::Store.new(dir)
      save(store, description(["ancien.example.net"]))
      save(store, description(to: Time.utc + 60.days))
      inventory = Bezel::Inventory.new(fake_config, store)
      inventory.entries.map { |entry| {entry.name, entry.state} }
        .should eq([{"example.net", "valid"}, {"ancien.example.net", "unmanaged"}])
      JSON.parse(inventory.to_json)[0]["days_left"].as_i.should be_close(60, 1)

      File.chmod(File.join(dir, "bezel/certs/example.net"), 0o777)
      broken = Bezel::Inventory.new(fake_config, store)
      broken.entries.first.state.should eq("unreadable")
      broken.errors.size.should eq(1)
      File.chmod(File.join(dir, "bezel/certs/example.net"), 0o700)
    end
  end
end
