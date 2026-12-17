require "./spec_helper"

private ACCOUNT = <<-TOML
  [accounts.le]
  directory = "https://acme.example.org/directory"

  TOML

private SOLVERS = <<-TOML
  [solvers.web]
  type = "webroot"
  webroot = "/srv/acme"
  [solvers.gandi]
  type = "dns"
  provider = "gandi"
  zones = ["example.net", "sub.example.net", "validation.example.org"]

  TOML

# Faux secret : il ne doit apparaître dans aucun message.
private SECRET = "s3cr3tValeurEnClair"

private def parse(text : String) : Bezel::Config
  Bezel::Config.parse(text)
end

private def certificate(lines : String) : Bezel::Config::Certificate
  parse("#{ACCOUNT}#{SOLVERS}[[certificates]]\naccount = \"le\"\n#{lines}").certificates.first
end

# Vérifie la clé et l'emplacement de l'erreur levée par le bloc.
private def expect_config_error(key : String, path : String? = nil, &) : Bezel::ConfigError
  error = expect_raises(Bezel::ConfigError) { yield }
  error.key.should eq(key)
  error.params["path"]?.should eq(path) if path
  error.localized.should_not contain("%{")
  error
end

private def expect_certificate_error(key : String, path : String, lines : String)
  expect_config_error(key, path) { certificate(lines) }
end

describe Bezel::Config do
  describe "exemple livré" do
    it "est valide tel quel, sans demander de certificat" do
      config = Bezel::Config.load(File.join(Program::ROOT, "examples", "bezel.toml"))
      config.certificates.should be_empty
      config.accounts["letsencrypt"].accept_terms.should be_false
      Bezel::Config::SAMPLE.should eq(File.read(File.join(Program::ROOT, "examples", "bezel.toml")))
    end

    it "est valide avec tous ses exemples activés" do
      config = parse(Bezel::Config::SAMPLE.gsub(/^#(?=[^\s#])/m, ""))
      config.certificates.map(&.name).should eq(["www.example.com", "example.net", "example.org"])
      config.solvers.values.map(&.class.name.split("::").last).should eq(%w[Webroot Standalone Dns Dns Dns DnsHook])
      Bezel::Provider.check(config)
      config.accounts["interne"].eab.should eq(Bezel::Config::Eab.new("INTERNE_EAB_KID", "INTERNE_EAB_HMAC"))
      config.certificate("example.org").try(&.challenge_domain("*.example.org")).should eq("validation.example.org")
    end
  end

  describe "valeurs par défaut" do
    it "du certificat" do
      cert = certificate(%(domains = ["Example.net", "*.example.net"]\nsolver = "gandi"))
      cert.name.should eq("example.net")
      cert.renew_days.should eq(30)
      cert.key_type.should eq("ec-256")
      cert.account.name.should eq("le")
      cert.reload.should be_nil
      cert.challenge_domain("*.example.net").should eq("example.net")
    end

    it "des solveurs" do
      config = parse(%([solvers.a]\ntype = "standalone"\n[solvers.b]\ntype = "dns-hook"\npresent_command = ["/x"]\ncleanup_command = ["/x", ""]))
      config.solvers["a"].as(Bezel::Config::Standalone).port.should eq(80)
      hook = config.solvers["b"].as(Bezel::Config::DnsHook)
      hook.propagation_seconds.should eq(60)
      hook.cleanup_command.should eq(["/x", ""])
      hook.dns?.should be_true
    end

    it "choisit la zone la plus précise" do
      solver = parse(SOLVERS).solvers["gandi"].as(Bezel::Config::Dns)
      solver.zone_for("a.sub.example.net").should eq("sub.example.net")
      solver.zone_for("a.example.net").should eq("example.net")
      solver.zone_for("example.com").should be_nil
      solver.zone_for("notexample.net").should be_nil
      solver.zone_for("xsub.example.net").should eq("example.net")
    end
  end

  describe "secrets" do
    it "refuse une valeur là où une référence est attendue, sans la recopier" do
      [SECRET, SECRET.upcase, "deadbeef", "AKIAIOSFODNN7EXAMPLE", "0_A", "_A"].each do |value|
        error = expect_config_error("config.not_reference", "accounts.le.eab.hmac_key_env") do
          parse(%(#{ACCOUNT}eab = { kid_env = "EAB_KID", hmac_key_env = "#{value}" }))
        end
        "#{error.message} #{error.localized} #{error.inspect_with_backtrace}".should_not contain(value)
      end
      expect_config_error("config.not_reference", "solvers.x.credentials") do
        parse(%([solvers.x]\ntype = "dns-hook"\npresent_command = ["/x"]\ncleanup_command = ["/x"]\ncredentials = ["#{SECRET}"]))
      end
    end

    it "ne recopie la valeur ni d'une clé inconnue, ni d'un TOML fautif, ni d'un mauvais type" do
      [%([solvers.x]\ntype = "dns"\ntoken = "#{SECRET}"),
       %([solvers.x]\ntype = "#{SECRET}"),
       %(#{ACCOUNT}eab = #{SECRET}),
       %(#{ACCOUNT}eab = "#{SECRET}"),
       %(#{ACCOUNT}eab = { kid_env = "A_B", hmac_key_env = "#{SECRET}),
       %([accounts.x]\ndirectory = "https://user:#{SECRET}@example.org/"),
       %(#{ACCOUNT}contacts = ["#{SECRET}"]),
      ].each do |text|
        error = expect_raises(Bezel::ConfigError) { parse(text) }
        "#{error.message} #{error.localized} #{error.inspect_with_backtrace}".should_not contain(SECRET)
        error.cause.should be_nil
      end
    end
  end

  it "refuse les clés inconnues à chaque niveau" do
    expect_config_error("config.unknown_key", "extra") { parse("extra = 1") }
    expect_config_error("config.unknown_key", "accounts.le.extra") { parse("#{ACCOUNT}extra = 1") }
    expect_config_error("config.unknown_key", "accounts.le.eab.extra") { parse("#{ACCOUNT}eab = { extra = 1 }") }
    expect_config_error("config.unknown_key", "solvers.w.port") do
      parse(%([solvers.w]\ntype = "webroot"\nwebroot = "/x"\nport = 80))
    end
    expect_certificate_error("config.unknown_key", "certificates[1].renew", %(domains = ["a.net"]\nrenew = 3))
  end

  it "donne la position d'une erreur de syntaxe, et signale un doublon" do
    expect_config_error("config.syntax") { parse("version = 1\nx = = 2") }.params["line"].should eq("2")
    expect_config_error("config.structure") { parse("version = 1\nversion = 1") }
  end

  it "refuse une version de schéma inconnue" do
    expect_config_error("config.unsupported_version") { parse("version = 2\nnouveau = 1") }
  end

  it "lit la table vault, et a des valeurs par défaut" do
    defaults = parse("").vault
    defaults.file.should eq("/usr/local/etc/bezel/credentials.toml.age")
    defaults.identity.should eq("/usr/local/etc/bezel/identity")
    defaults.environment?.should be_false
    vault = parse(%([vault]\nfile = "/a.toml.age"\nidentity = "/b"\nage = "/c")).vault
    {vault.file, vault.identity, vault.age}.should eq({"/a.toml.age", "/b", "/c"})
    parse(%([vault]\nsource = "environment")).vault.environment?.should be_true
    expect_config_error("config.unknown_key", "vault.file") { parse(%([vault]\nsource = "environment"\nfile = "/a")) }
    expect_config_error("config.unknown_source", "vault.source") { parse(%([vault]\nsource = "env")) }
    expect_config_error("config.not_absolute", "vault.identity") { parse(%([vault]\nidentity = "~/identity")) }
  end

  it "refuse un compte invalide" do
    ["http://example.org/", "https:///x", "example.org", "https://a b/", "https://user@example.org/"].each do |url|
      expect_config_error("config.invalid_directory") { parse(%([accounts.x]\ndirectory = "#{url}")) }
    end
    expect_config_error("config.missing", "accounts.x.directory") { parse("[accounts.x]") }
    ["a@example.net", "mailto:a@b", "mailto:a@example.net,b@example.net", "mailto:a@example.net?subject=x"].each do |contact|
      expect_config_error("config.invalid_contact") { parse(%(#{ACCOUNT}contacts = ["#{contact}"])) }
    end
    ["../x", "A", "a/b", "a.b", ""].each do |name|
      expect_config_error("config.invalid_name") { parse(%([accounts."#{name}"]\ndirectory = "https://a.net/")) }
    end
  end

  it "refuse un solveur invalide" do
    {
      %(type = "webroot"\nwebroot = "relatif")                 => {"config.not_absolute", "webroot"},
      %(type = "webroot")                                      => {"config.missing", "webroot"},
      %(webroot = "/x")                                        => {"config.missing", "type"},
      %(type = "standalone"\nport = 0)                         => {"config.not_integer", "port"},
      %(type = "standalone"\nport = "80")                      => {"config.not_integer", "port"},
      %(type = "standalone"\naddresses = ["example.net"])      => {"config.invalid_address", "addresses"},
      %(type = "standalone"\nstop_command = ["/x"])            => {"config.missing", "start_command"},
      %(type = "standalone"\nstart_command = ["/x"])           => {"config.missing", "stop_command"},
      %(type = "dns"\nprovider = "gandi")                      => {"config.missing", "zones"},
      %(type = "dns"\nprovider = "gandi"\nzones = ["*.a.net"]) => {"config.invalid_domain", "zones"},
      %(type = "dns"\nprovider = "a/b"\nzones = ["a.net"])     => {"config.invalid_name", "provider"},
      %(type = "dns-hook"\ncleanup_command = ["/x"])           => {"config.missing", "present_command"},
      %(type = "dns-hook"\npresent_command = "/x add")         => {"config.not_command", "present_command"},
    }.each do |lines, (key, name)|
      expect_config_error(key, "solvers.s.#{name}") { parse("[solvers.s]\n#{lines}") }
    end
  end

  it "refuse une commande qui n'est pas une liste avec un chemin absolu" do
    [%("service nginx reload"), %("/usr/sbin/service nginx reload"), "[]", %(["service", "nginx"]),
     %(["/x", 1]), %([""]), %([["/x"]]), %(["/x", "a\\u0000b"])].each do |value|
      expect_certificate_error("config.not_command", "certificates[1].reload",
        %(domains = ["a.net"]\nsolver = "web"\nreload = #{value}))
    end
  end

  it "refuse un certificat invalide" do
    {
      %(solver = "web")                                                                         => {"config.missing", "domains"},
      %(domains = []\nsolver = "web")                                                           => {"config.not_strings", "domains"},
      %(domains = "a.net"\nsolver = "web")                                                      => {"config.not_strings", "domains"},
      %(domains = ["../a.net"]\nsolver = "web")                                                 => {"config.invalid_domain", "domains"},
      %(domains = ["a.net", "A.net"]\nsolver = "web")                                           => {"config.duplicate_domain", "domains"},
      %(domains = ["a.net"])                                                                    => {"config.missing", "solver"},
      %(domains = ["a.net"]\nsolver = "absent")                                                 => {"config.unknown_solver", "solver"},
      %(domains = ["a.net"]\nsolver = "web"\nrenew_days = 0)                                    => {"config.not_integer", "renew_days"},
      %(domains = ["a.net"]\nsolver = "web"\nkey_type = "rsa-2048")                             => {"config.unknown_key_type", "key_type"},
      %(domains = ["*.example.net"]\nsolver = "web")                                            => {"config.wildcard_without_dns", "solver"},
      %(domains = ["a.net"]\nsolver = "gandi")                                                  => {"config.outside_zones", "solver"},
      %(domains = ["a.net"]\nsolver = "web"\nchallenge_aliases = { "a.net" = "b.net" })         => {"config.alias_without_dns", "challenge_aliases"},
      %(domains = ["a.net"]\nsolver = "gandi"\nchallenge_aliases = { "b.net" = "example.net" }) => {"config.unknown_alias", "challenge_aliases"},
    }.each do |lines, (key, name)|
      expect_certificate_error(key, "certificates[1].#{name}", lines)
    end
    expect_config_error("config.unknown_account", "certificates[1].account") do
      parse(%(#{SOLVERS}[[certificates]]\ndomains = ["a.net"]\naccount = "x"\nsolver = "web"))
    end
    expect_config_error("config.not_tables", "certificates") { parse("[certificates]\na = 1") }
    expect_config_error("config.duplicate_certificate", "certificates[2].domains") do
      one = %([[certificates]]\ndomains = ["a.net"]\naccount = "le"\nsolver = "web"\n)
      parse("#{ACCOUNT}#{SOLVERS}#{one}#{one}")
    end
  end

  it "un alias DNS rend valide un domaine hors des zones du solveur" do
    cert = certificate(%(domains = ["a.net", "*.a.net"]\nsolver = "gandi"\nchallenge_aliases = { "a.net" = "validation.example.org" }))
    cert.challenge_domain("a.net").should eq("validation.example.org")
    cert.challenge_domain("*.a.net").should eq("validation.example.org")
  end

  it "signale une valeur qui fait échouer le parseur autrement que par une erreur de syntaxe" do
    ["99999999999999999999", "0xffffffffffffffffffffff", "2026-13-45", "99:99:99", "2026-02-30T25:61:00Z", %("\\UFFFFFFFF")].each do |value|
      expect_raises(Bezel::ConfigError) { Bezel::Config.parse("version = #{value}") }
    end
  end

  describe ".load" do
    it "signale un fichier absent, illisible ou modifiable par tous" do
      with_tmpdir do |dir|
        path = File.join(dir, "bezel.toml")
        expect_config_error("config.not_found", path) { Bezel::Config.load(path) }
        expect_config_error("config.unreadable", dir) { Bezel::Config.load(dir) }
        File.write(path, ACCOUNT)
        Bezel::Config.load(path).accounts.keys.should eq(["le"])
        File.chmod(path, 0o666)
        expect_config_error("config.permissions", path) { Bezel::Config.load(path) }
        File.chmod(path, 0o660)
        expect_config_error("config.permissions", path) { Bezel::Config.load(path) }
        File.chmod(path, 0o600)
        File.chmod(dir, 0o770)
        expect_config_error("config.permissions", dir) { Bezel::Config.load(path) }
      end
    end
  end
end
