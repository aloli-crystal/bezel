require "./spec_helper"
require "./support/providers/memory"

private SECRET = "jetonSecretDuScript"

private CONTENT = <<-TOML
  [script]
  MON_DNS_TOKEN = "#{SECRET}"
  AUTRE_TOKEN = "#{SECRET}-non-nommee"
  TOML

# « DNS » factice : un répertoire par nom, un fichier par valeur. Le script
# note aussi son environnement et ses arguments.
private HOOK = <<-'SH'
  set -eu
  dns="$(dirname "$0")/dns"
  env | sort > "$(dirname "$0")/env.$BEZEL_ACTION"
  printf '%s\n' "$@" > "$(dirname "$0")/args.$BEZEL_ACTION"
  mkdir -p "$dns/$BEZEL_RECORD_NAME"
  case "$1" in
    add) : > "$dns/$BEZEL_RECORD_NAME/$BEZEL_RECORD_VALUE" ;;
    del) rm "$dns/$BEZEL_RECORD_NAME/$BEZEL_RECORD_VALUE" ;;
  esac
  SH

private def with_hook(body = HOOK, credentials = ["MON_DNS_TOKEN"], aliases = {} of String => String,
                      propagation = 0, timeout = 10.seconds, &)
  with_vault(CONTENT) do |coffre, dir|
    script = write_script(File.join(dir, "hook"), body)
    settings = Bezel::Config::DnsHook.new("script", [script, "add"], [script, "del"], propagation, credentials)
    yield Bezel::Solvers::DnsHook.new(settings, coffre.open, aliases, timeout), dir
  end
end

private def values(dir : String, name : String) : Array(String)
  Dir.children(File.join(dir, "dns", name)).sort!
end

private def txt(challenge : Bezel::Solver::Challenge) : String
  Bezel::Solvers::Dns01.txt_value(challenge.key_authorization)
end

describe Bezel::Solvers::DnsHook do
  it "publie les deux valeurs d'un wildcard et de son domaine, puis ne retire que les siennes" do
    with_hook do |solver, dir|
      name = "_acme-challenge.example.net"
      Dir.mkdir_p(File.join(dir, "dns", name))
      File.write(File.join(dir, "dns", name, "autre"), "")
      one, two = fake_challenge(1), fake_challenge(2)
      solver.solve([one, two]) do
        values(dir, name).should eq(["autre", txt(one), txt(two)].sort!)
      end.should be_empty
      values(dir, name).should eq(["autre"])
    end
  end

  it "donne les paramètres par l'environnement et par les arguments, et les seuls secrets nommés" do
    ENV["BEZEL_SPEC_TOKEN"] = "#{SECRET}-environnement"
    with_hook do |solver, dir|
      challenge = fake_challenge
      solver.solve([challenge]) { }
      %w[present cleanup].zip(%w[add del]) do |action, argument|
        File.read_lines(File.join(dir, "args.#{action}")).should eq(
          [argument, "_acme-challenge.example.net", txt(challenge)])
        env = File.read(File.join(dir, "env.#{action}"))
        env.should contain("BEZEL_ACTION=#{action}\n")
        env.should contain("BEZEL_DOMAIN=example.net\n")
        env.should contain("BEZEL_RECORD_NAME=_acme-challenge.example.net\n")
        env.should contain("BEZEL_RECORD_VALUE=#{txt(challenge)}\n")
        env.should contain("MON_DNS_TOKEN=#{SECRET}\n")
        env.should_not contain("AUTRE_TOKEN")
        env.should_not contain("BEZEL_SPEC_TOKEN")
      end
      "#{solver.inspect} #{solver.pretty_inspect} #{solver}".should_not contain(SECRET)
    end
  ensure
    ENV.delete("BEZEL_SPEC_TOKEN")
  end

  it "n'ouvre pas le coffre si aucun identifiant n'est nommé" do
    with_hook(credentials: [] of String) do |solver, dir|
      File.delete(File.join(dir, "identity"))
      solver.solve([fake_challenge]) { }.should be_empty
    end
  end

  it "un identifiant absent arrête tout avant de lancer un script" do
    with_hook(credentials: ["MON_DNS_TOKEN", "ABSENT_TOKEN"]) do |solver, dir|
      error = expect_raises(Bezel::VaultError) { solver.solve([fake_challenge]) { } }
      error.params["variable"].should eq("ABSENT_TOKEN")
      Dir.exists?(File.join(dir, "dns")).should be_false
    end
  end

  it "écrit sous l'alias du domaine" do
    with_hook(aliases: {"example.net" => "validation.example.org"}) do |solver, dir|
      challenge = fake_challenge
      solver.solve([challenge]) do
        values(dir, "_acme-challenge.validation.example.org").should eq([txt(challenge)])
        File.read(File.join(dir, "env.present")).should contain("BEZEL_DOMAIN=example.net\n")
      end
    end
  end

  it "signale l'échec d'un script sans rien montrer de ses sorties, et nettoie" do
    body = <<-SH
      echo "$BEZEL_ACTION" >> "$(dirname "$0")/log"
      echo "$MON_DNS_TOKEN"; echo "$MON_DNS_TOKEN" >&2
      [ "$BEZEL_ACTION" = cleanup ] || exit 7
      SH
    with_hook(body) do |solver, dir|
      error = expect_raises(Bezel::SolverError) { solver.solve([fake_challenge(1), fake_challenge(2)]) { } }
      error.key.should eq("solver.hook_failed")
      {error.params["action"], error.params["domain"], error.params["status"]}.should eq({"present", "example.net", "7"})
      "#{error.localized} #{error.inspect_with_backtrace}".should_not contain(SECRET)
      File.read_lines(File.join(dir, "log")).should eq(["present", "cleanup"])
    end
  end

  it "nettoie après une validation refusée, et continue si un nettoyage échoue" do
    body = <<-SH
      echo "$BEZEL_ACTION" >> "$(dirname "$0")/log"
      [ "$BEZEL_ACTION" = present ]
      SH
    with_hook(body) do |solver, dir|
      reported = [] of String
      solver.report = ->(error : Bezel::Error) { reported << error.params["action"]; nil }
      expect_raises(Exception, "refus") { solver.solve([fake_challenge(1), fake_challenge(2)]) { raise "refus" } }
      File.read_lines(File.join(dir, "log")).should eq(%w[present present cleanup cleanup])
      reported.should eq(%w[cleanup cleanup])
    end
  end

  it "arrête un script trop long" do
    with_hook("[ $BEZEL_ACTION = cleanup ] || exec sleep 60", timeout: 200.milliseconds) do |solver, _|
      solver.report = ->(_error : Bezel::Error) { nil }
      expect_raises(Bezel::CommandError) { solver.solve([fake_challenge]) { } }.key.should eq("command.timeout")
    end
  end

  it "n'attend la propagation qu'une fois" do
    with_hook(propagation: 1) do |solver, _|
      elapsed = Time.measure { solver.solve([fake_challenge(1), fake_challenge(2)]) { } }
      elapsed.should be > 1.second
      elapsed.should be < 1.9.seconds
    end
  end

  it "refuse un domaine qui n'en est pas un" do
    with_hook do |solver, dir|
      ["example.net; id", "$(id).net", "../x.net", "-a.net", "*.example.net"].each do |domain|
        expect_raises(Bezel::SolverError) { solver.present(domain, "", "x") }.key.should eq("solver.invalid_domain")
      end
      Dir.exists?(File.join(dir, "dns")).should be_false
    end
  end
end

describe "examples/dns-hook.sh" do
  it "ajoute puis retire une valeur avec nsupdate, sans secret en argument" do
    with_tmpdir do |dir|
      nsupdate = write_script(File.join(dir, "nsupdate"), %(echo "args: $*"\ncat))
      run = ->(action : String) do
        output = IO::Memory.new
        status = Process.run(File.join(Program::ROOT, "examples", "dns-hook.sh"), output: output, env: {
          "NSUPDATE" => nsupdate, "BEZEL_ACTION" => action, "BEZEL_DOMAIN" => "example.net",
          "BEZEL_RECORD_NAME" => "_acme-challenge.example.net", "BEZEL_RECORD_VALUE" => "-valeur",
          "DNS_TSIG_KEY" => "hmac-sha256:cle #{SECRET}",
        })
        {status.exit_code, output.to_s.lines}
      end
      start = ["args: ", "server ns1.example.net", "key hmac-sha256:cle #{SECRET}"]
      run.call("present").should eq({0, start + [%(update add _acme-challenge.example.net. 60 TXT "-valeur"), "send"]})
      run.call("cleanup").should eq({0, start + [%(update delete _acme-challenge.example.net. TXT "-valeur"), "send"]})
      run.call("autre")[0].should eq(2)
    end
  end
end

describe Bezel::Solvers do
  it "construit le solveur demandé par la configuration, sans ouvrir le coffre" do
    config = Bezel::Config.parse(<<-TOML)
      [accounts.le]
      directory = "https://acme.example.org/directory"
      [solvers.web]
      type = "webroot"
      webroot = "/srv/acme"
      [solvers.seul]
      type = "standalone"
      [solvers.script]
      type = "dns-hook"
      present_command = ["/x"]
      cleanup_command = ["/x"]
      credentials = ["MON_DNS_TOKEN"]
      [solvers.dns]
      type = "dns"
      provider = "memory"
      zones = ["example.net"]
      #{%w[web seul script dns].map { |name| %([[certificates]]\ndomains = ["#{name}.example.net"]\naccount = "le"\nsolver = "#{name}"\n) }.join}
      TOML
    vault = Bezel::Vault.new(Bezel::Config::Vault.new(file: "/nonexistent", identity: "/nonexistent"))
    config.certificates.map { |certificate| Bezel::Solvers.build(certificate, vault).class }.should eq([
      Bezel::Solvers::Webroot, Bezel::Solvers::Standalone, Bezel::Solvers::DnsHook, Bezel::Solvers::DnsProvider,
    ])
  end
end
