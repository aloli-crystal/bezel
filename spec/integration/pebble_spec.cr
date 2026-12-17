require "../spec_helper"
require "../support/pebble_bench"

# Scénarios de bout en bout avec le vrai programme, hors de la suite normale :
# ils demandent le banc de `lib/acme/scripts/pebble.sh`, qui définit ces
# variables, avec PEBBLE_OWN_HTTP01=1.

private def certificate(domains : Array(String), solver : String, extra = "") : String
  <<-TOML
    [[certificates]]
    domains = #{domains.inspect}
    account = "banc"
    solver = "#{solver}"
    #{extra}
    TOML
end

private def lines(path : String) : Array(String)
  File.exists?(path) ? File.read_lines(path) : [] of String
end

private def wait_until(limit = 20.seconds, & : -> Bool) : Nil
  deadline = Time.instant + limit
  until yield
    raise "délai dépassé" if Time.instant > deadline
    sleep 20.milliseconds
  end
end

# Vrai si le service factice répond, et non Bezel : il ferme sans un mot.
private def service_up?(port : Int32) : Bool
  socket = TCPSocket.new("127.0.0.1", port, connect_timeout: 1.second)
  socket.read_timeout = 1.second
  socket.remote_address
  socket.gets.nil?
rescue IO::Error
  false
ensure
  socket.try(&.close)
end

# Bezel avec des fournisseurs DNS intégrés dont l'API est simulée.
class BancProgram
  class_getter instance : Program { Program.new("spec/support/providers/banc.cr") }
end

# Identifiants factices des fournisseurs simulés.
BANC_CREDENTIALS = {
  "OVH_APPLICATION_KEY"    => "cle-application-banc",
  "OVH_APPLICATION_SECRET" => "secret-application-banc",
  "OVH_CONSUMER_KEY"       => "cle-consommateur-banc",
  "GANDI_PAT"              => "jeton-gandi-banc",
  "HCLOUD_TOKEN"           => "jeton-hetzner-banc",
}

class ServiceProgram
  class_getter instance : Program { Program.new("spec/support/service.cr") }
end

# Un vrai service sur le port de validation, avec ses scripts d'arrêt et de
# relance, comme `service nginx onestop` et `onestart`.
private def with_service(domains : Array(String), pause = "0", &)
  with_tmpdir do |dir|
    port = PebbleBench::PORT
    write_script(File.join(dir, "start"), <<-SH)
      echo start >> "#{dir}/service.log"
      "#{ServiceProgram.instance.path}" serve #{port} >/dev/null 2>&1 &
      echo $! > "#{dir}/pid"
      SH
    write_script(File.join(dir, "stop"), <<-SH)
      kill "$(cat "#{dir}/pid")"
      echo stop >> "#{dir}/service.log"
      sleep #{pause}
      SH
    solver = <<-TOML
      [solvers.seul]
      type = "standalone"
      addresses = ["127.0.0.1"]
      port = #{port}
      stop_command = ["DIR/stop"]
      start_command = ["DIR/start"]
      TOML
    bench = PebbleBench.new(dir, solver, certificate(domains, "seul"))
    Process.run(File.join(dir, "start"))
    begin
      wait_until { service_up?(port) }
      yield bench, port
    ensure
      Process.run("/bin/sh", ["-c", "kill $(cat '#{dir}/pid')"])
      wait_until { !service_up?(port) }
    end
  end
end

# Transport dont une requête sur sept échoue : avant d'être envoyée, une fois
# servie (la réponse est perdue), ou par une erreur 503.
private class FlakyTransport < Acme::HttpTransport
  getter cuts = 0
  @count = 0
  @transport = Acme::DefaultHttpTransport.new(ca_file: ENV["ACME_PEBBLE_CA"])

  def request(method : String, url : String, headers : HTTP::Headers, body : String) : {Int32, HTTP::Headers, String}
    @count += 1
    return @transport.request(method, url, headers, body) unless @count % 7 == 1
    @cuts += 1
    case @cuts % 3
    when 0 then return {503, HTTP::Headers.new, "panne"}
    when 1 then @transport.request(method, url, headers, body)
    end
    raise Acme::Error.new("connectionFailed", {"host" => "banc", "reason" => "coupure"})
  end
end

private def check_interruption(bench : PebbleBench, process : Process, port : Int32, domain : String) : Nil
  process.terminate
  process.wait.exit_code.should eq(143)
  service_up?(port).should be_true
  lines(bench.path("service.log")).should eq(%w[start stop start])
  bench.store.certificate(domain).should be_nil
  # Un arrêt n'est pas un échec : l'exécution suivante aboutit.
  challenge_server("clear-aaaa", {host: "#{domain}."})
  bench.run!(0, "renew", "--apply")
  bench.verify(domain, [domain])
end

if ENV["ACME_PEBBLE_DIRECTORY"]?
  describe "bezel face à Pebble" do
    it "webroot : simule, émet, déploie, puis ne fait rien" do
      domain = PebbleBench.domain
      names = ["www.#{domain}", domain]
      hooks = <<-TOML
        pre_hook = ["DIR/hook", "pre"]
        post_hook = ["DIR/hook", "post"]
        deploy_hook = ["DIR/hook", "deploy"]
        reload = ["DIR/hook", "reload"]
        TOML
      with_webroot_bench(certificate(names, "web", hooks)) do |bench|
        write_script(bench.path("hook"), <<-SH)
          echo "$1 $BEZEL_CERTIFICATE $BEZEL_DOMAINS" >> "#{bench.dir}/hooks.log"
          [ "$1" = pre ] || [ "$1" = post ] || cmp "$BEZEL_FULLCHAIN" "$BEZEL_PRIVKEY" >/dev/null 2>&1
          test $? -ne 2
          SH

        output, _ = bench.run!(0, "renew")
        output.should contain("#{names.first} : un certificat serait demandé (il n'existe pas encore)")
        output.should contain("Simulation : rien n'a été modifié")
        Dir.children(bench.path("state")).should be_empty
        lines(bench.path("hooks.log")).should be_empty

        output, errors = bench.run!(0, "issue", names.first, "--apply", "--log=#{bench.path("log")}")
        output.should contain("Compte « banc » créé")
        output.should contain("#{names.first} : certificat déployé")
        errors.should be_empty
        bench.verify(names.first, names)
        lines(bench.path("hooks.log")).should eq(%w[pre post deploy reload].map { |step| "#{step} #{names.first} #{names.join(' ')}" })
        Dir.children(bench.path("www/.well-known/acme-challenge")).should be_empty
        log = File.read(bench.path("log"))
        log.lines.any?(/\A\S+Z info journal\.issued name="#{names.first}" date="\d{4}-\d\d-\d\d"\z/).should be_true
        log.should_not contain("PRIVATE")

        id = bench.id(names.first)
        bench.run!(2, "renew", "--apply", "--quiet").should eq({"", ""})
        bench.run!(2, "renew")[0].should contain("inchangé")
        bench.id(names.first).should eq(id)

        # Demande forcée : nouvelle clé, même chemin.
        key = bench.store.certificate(names.first).should_not(be_nil).privkey
        bench.run!(0, "renew", names.first, "--force", "--apply")
        bench.id(names.first).should_not eq(id)
        bench.store.certificate(names.first).should_not(be_nil).privkey.should_not eq(key)
        bench.verify(names.first, names)

        list = JSON.parse(bench.run!(0, "list", "--json")[0])
        list[0]["state"].should eq("valid")
        list[0]["domains"].should eq(names)
        bench.run!(0, "list")[0].should contain("valide")
      end
    end

    it "changement de SAN : redemande, ordre indifférent" do
      domain = PebbleBench.domain
      with_webroot_bench(certificate([domain], "web")) do |bench|
        bench.run!(0, "renew", "--apply")
        bench.configure(certificate([domain, "a.#{domain}", "b.#{domain}"], "web"))
        bench.run!(0, "renew")[0].should contain("la configuration a changé")
        bench.run!(0, "list")[0].should contain("à redemander")
        bench.run!(0, "renew", "--apply")
        bench.verify(domain, [domain, "a.#{domain}", "b.#{domain}"])
        bench.configure(certificate([domain, "b.#{domain}", "a.#{domain}"], "web"))
        bench.run!(2, "renew", "--apply")
      end
    end

    it "changement d'URL de l'autorité : compte retrouvé, certificat redemandé" do
      domain = PebbleBench.domain
      with_webroot_bench(certificate([domain], "web")) do |bench|
        bench.run!(0, "register")[0].should contain("serait enregistré")
        bench.run!(0, "register", "--apply")[0].should contain("créé")
        bench.run!(2, "register", "--apply")[0].should contain("déjà enregistré")
        bench.run!(0, "renew", "--apply")
        url = bench.store.account("banc").should_not(be_nil).account_url
        key = bench.store.account_key("banc")

        bench.configure(directory: ENV["ACME_PEBBLE_DIRECTORY"].sub("127.0.0.1", "localhost"))
        bench.run!(0, "renew", "--apply")[0].should contain("Compte « banc » retrouvé")
        File.basename(bench.store.account("banc").should_not(be_nil).account_url).should eq(File.basename(url))
        bench.store.account_key("banc").should eq(key)

        # Un compte que l'autorité ne connaît plus est recréé.
        known = bench.store.account("banc").should_not(be_nil)
        bench.store.save_account("banc", Bezel::Store::AccountRecord.new(
          known.directory_url, "#{File.dirname(known.account_url)}/ffffffff"))
        bench.run!(0, "issue", domain, "--force", "--apply")[0].should contain("retrouvé")
        bench.verify(domain, [domain])
      end
    end

    it "validation refusée : erreur claire, délai, puis reprise" do
      good, bad = PebbleBench.domain, PebbleBench.domain
      solvers = certificate([bad], "web") + "\n\n" + certificate([good], "bon")
      with_tmpdir do |dir|
        Dir.mkdir(File.join(dir, "www"))
        Dir.mkdir(File.join(dir, "ailleurs"))
        bench = PebbleBench.new(dir, <<-TOML, solvers)
          [solvers.web]
          type = "webroot"
          webroot = "DIR/ailleurs"
          [solvers.bon]
          type = "webroot"
          webroot = "DIR/www"
          TOML
        PebbleBench.with_web_server(File.join(dir, "www")) do
          # Le second certificat est émis malgré l'échec du premier.
          output, errors = bench.run!(1, "renew", "--apply")
          errors.should contain("#{bad} : L'autorité n'a pas validé « #{bad} »")
          errors.should contain("Explication de l'autorité")
          output.should contain("#{good} : certificat enregistré")
          bench.verify(good, [good])
          Dir.children(File.join(dir, "ailleurs/.well-known/acme-challenge")).should be_empty

          # Pas de nouvel essai automatique tout de suite.
          output, errors = bench.run!(1, "renew", "--apply")
          output.should_not contain("demande d'un certificat")
          errors.should contain("Nouvel essai reporté")
          list = JSON.parse(bench.run!(0, "list", "-j")[0])
          list[0]["state"].should eq("absent")
          list[0]["last_failure"]["key"].should eq("acme.authorizationFailed")
          list[0]["last_failure"]["count"].should eq(1)

          # Une demande explicite n'attend pas.
          FileUtils.rm_rf(File.join(dir, "ailleurs"))
          File.symlink(File.join(dir, "www"), File.join(dir, "ailleurs"))
          bench.run!(0, "issue", bad, "--apply")
          bench.verify(bad, [bad])
          JSON.parse(bench.run!(0, "list", "-j")[0])[0]["last_failure"].raw.should be_nil
        end
      end
    end

    it "rechargement en échec : certificat gardé, déploiement rejoué" do
      domain = PebbleBench.domain
      with_webroot_bench(certificate([domain], "web", %(reload = ["DIR/reload"]))) do |bench|
        write_script(bench.path("reload"), %(echo reload >> "#{bench.dir}/reload.log"\ntest -e "#{bench.dir}/ok"))
        _, errors = bench.run!(1, "renew", "--apply")
        errors.should contain("rejouera deploy_hook et reload")
        bench.verify(domain, [domain])
        id = bench.id(domain)
        bench.run!(0, "list")[0].should contain("à déployer")

        bench.run!(1, "renew", "--apply")
        File.touch(bench.path("ok"))
        bench.run!(0, "renew")[0].should contain("le déploiement serait rejoué")
        bench.run!(0, "renew", "--apply")[0].should contain("certificat déployé")
        bench.run!(2, "renew", "--apply")
        lines(bench.path("reload.log")).size.should eq(3)
        bench.id(domain).should eq(id)
      end
    end

    it "processus tué avant la fin du rechargement : déploiement rejoué" do
      domain = PebbleBench.domain
      with_webroot_bench(certificate([domain], "web", %(reload = ["DIR/reload"]))) do |bench|
        write_script(bench.path("reload"), <<-SH)
          echo reload >> "#{bench.dir}/reload.log"
          [ -e "#{bench.dir}/ok" ] || kill -9 $PPID
          SH
        status = bench.start("renew", "--apply").wait
        status.signal_exit?.should be_true
        id = bench.id(domain)
        File.touch(bench.path("ok"))
        bench.run!(0, "renew", "--apply")[0].should contain("certificat déployé")
        bench.id(domain).should eq(id)
        lines(bench.path("reload.log")).size.should eq(2)
      end
    end

    it "deux exécutions simultanées : un seul certificat" do
      domain = PebbleBench.domain
      with_webroot_bench(certificate([domain], "web", %(reload = ["DIR/reload"]))) do |bench|
        write_script(bench.path("reload"), %(echo reload >> "#{bench.dir}/reload.log"))
        codes = Array.new(2) { bench.start("renew", "--apply") }.map(&.wait.exit_code)
        codes.sort.should eq([0, 2])
        lines(bench.path("reload.log")).size.should eq(1)
        Dir.children(File.join(bench.store.root, "certs", domain, "generations")).size.should eq(1)
      end
    end

    it "standalone : arrête et relance un vrai service" do
      domain = PebbleBench.domain
      with_service([domain, "www.#{domain}"]) do |bench, port|
        bench.run!(0, "renew", "--apply")
        bench.verify(domain, [domain, "www.#{domain}"])
        service_up?(port).should be_true
        lines(bench.path("service.log")).should eq(%w[start stop start])
        # Rien à faire : le service n'est pas touché.
        bench.run!(2, "renew", "--apply")
        lines(bench.path("service.log")).size.should eq(3)
      end
    end

    it "standalone : relance le service après une validation refusée" do
      domain = PebbleBench.domain
      with_service([domain]) do |bench, port|
        # Le nom mène à une adresse où rien n'écoute.
        challenge_server("add-a", {host: "#{domain}.", addresses: ["127.0.0.9"]})
        _, errors = bench.run!(1, "renew", "--apply")
        errors.should contain("n'a pas validé « #{domain} »")
        service_up?(port).should be_true
        lines(bench.path("service.log")).should eq(%w[start stop start])
      end
    end

    it "standalone : relance le service après SIGTERM pendant son arrêt" do
      domain = PebbleBench.domain
      with_service([domain], pause: "1") do |bench, port|
        process = bench.start("renew", "--apply")
        wait_until { lines(bench.path("service.log")).includes?("stop") }
        check_interruption(bench, process, port, domain)
      end
    end

    it "standalone : relance le service après SIGTERM pendant la validation" do
      domain = PebbleBench.domain
      # Pebble commence par l'adresse IPv6, où la connexion reste sans réponse.
      silent = TCPServer.new("::1", PebbleBench::PORT)
      begin
        with_service([domain]) do |bench, port|
          challenge_server("add-aaaa", {host: "#{domain}.", addresses: ["::1"]})
          process = bench.start("renew", "--apply")
          # Bezel sonde d'abord les adresses de la machine ; Pebble, lui, envoie
          # sa requête.
          connection = silent.accept
          until connection.peek.try(&.empty?) == false
            connection.close
            connection = silent.accept
          end
          service_up?(port).should be_false
          check_interruption(bench, process, port, domain)
          connection.close
        end
      ensure
        silent.close
      end
    end

    it "SIGTERM avec post_hook : tout est nettoyé, rien n'est déployé, sortie d'erreur fermée" do
      domain = PebbleBench.domain
      silent = TCPServer.new("::1", PebbleBench::PORT)
      begin
        hooks = %(post_hook = ["DIR/hook", "post"]\nreload = ["DIR/hook", "reload"])
        with_webroot_bench(certificate([domain], "web", hooks)) do |bench|
          write_script(bench.path("hook"), %(echo $1 >> "#{bench.dir}/hooks.log"; exit 1))
          challenge_server("add-aaaa", {host: "#{domain}.", addresses: ["::1"]})
          reader, writer = IO.pipe
          process = bench.start("renew", "--apply", error: writer)
          writer.close
          reader.close
          # Bezel sonde d'abord les adresses de la machine ; Pebble, lui, envoie
          # sa requête.
          connection = silent.accept
          until connection.peek.try(&.empty?) == false
            connection.close
            connection = silent.accept
          end
          process.terminate
          process.wait.exit_code.should eq(143)
          connection.close
          lines(bench.path("hooks.log")).should eq(["post"])
          Dir.children(bench.path("www/.well-known/acme-challenge")).should be_empty
        end
      ensure
        silent.close
      end
    end

    it "dns-hook : wildcard et apex, chaque valeur retirée" do
      domain = PebbleBench.domain
      names = [domain, "*.#{domain}"]
      with_tmpdir do |dir|
        bench = PebbleBench.new(dir, PebbleBench::DNS_SOLVER, certificate(names, "script"))
        bench.write_dns_hook
        bench.run!(0, "renew", "--apply")
        bench.verify(domain, names)
        calls = lines(bench.path("dns.log")).map(&.split)
        calls.map(&.first).should eq(%w[present present cleanup cleanup])
        calls.map(&.[1]).uniq!.should eq(["_acme-challenge.#{domain}"])
        calls.map(&.last).uniq!.size.should eq(2)
        txt_records("_acme-challenge.#{domain}").should be_empty
      end
    end

    %w[ovh-banc gandi-banc hetzner-banc].each do |provider|
      it "fournisseur intégré #{provider} (API simulée) : wildcard et apex, chaque valeur retirée" do
        domain = PebbleBench.domain
        names = [domain, "*.#{domain}"]
        with_tmpdir do |dir|
          solver = %([solvers.banc]\ntype = "dns"\nprovider = "#{provider}"\nzones = ["example.net"]\npropagation_seconds = 0\n)
          bench = PebbleBench.new(dir, solver, certificate(names, "banc"), vault: %([vault]\nsource = "environment"),
            program: BancProgram.instance, env: BANC_CREDENTIALS)
          bench.run!(0, "renew", "--apply")
          bench.verify(domain, names)
          txt_records("_acme-challenge.#{domain}").should be_empty
        end
      end
    end

    it "wildcard seul : nom de répertoire sans étoile" do
      domain = PebbleBench.domain
      with_tmpdir do |dir|
        bench = PebbleBench.new(dir, PebbleBench::DNS_SOLVER, certificate(["*.#{domain}"], "script"))
        bench.write_dns_hook
        bench.run!(0, "issue", "*.#{domain}", "-a")
        bench.verify("*.#{domain}", ["*.#{domain}"])
      end
    end

    it "alias DNS : refuse un CNAME absent, puis écrit et retire le TXT dans la zone de l'alias" do
      domain, target = PebbleBench.domain, "validation-#{PebbleBench.domain}"
      names = [domain, "*.#{domain}"]
      with_tmpdir do |dir|
        solver = PebbleBench::DNS_SOLVER + %(\nresolver = "#{ENV["ACME_PEBBLE_DNS"]}")
        bench = PebbleBench.new(dir, solver, certificate(names, "script", %(challenge_aliases = { "#{domain}" = "#{target}" })))
        bench.write_dns_hook

        ["renew", "issue"].each do |command|
          [[domain], [domain, "--apply"]].each do |args|
            _, errors = bench.run!(1, [command] + args)
            errors.should contain("CNAME absent")
            errors.should contain("_acme-challenge.#{domain}. CNAME _acme-challenge.#{target}.")
          end
        end
        lines(bench.path("dns.log")).should be_empty
        bench.store.account("banc").should be_nil

        challenge_server("set-cname", {host: "_acme-challenge.#{domain}.", target: "_acme-challenge.#{target}."})
        bench.run!(0, "renew")[0].should contain("alias DNS : #{domain} validé par #{target}")
        bench.run!(0, "renew", "--apply")
        bench.verify(domain, names)
        calls = lines(bench.path("dns.log")).map(&.split)
        calls.map(&.first).should eq(%w[present present cleanup cleanup])
        calls.map(&.[1]).uniq!.should eq(["_acme-challenge.#{target}"])
        txt_records("_acme-challenge.#{target}").should be_empty
      end
    end

    it "compte externe (EAB) lu dans un coffre age" do
      with_vault(<<-TOML) do |vault, _|
        [banc]
        BANC_EAB_KID = "#{ENV["ACME_PEBBLE_EAB_KID"]}"
        BANC_EAB_HMAC = "#{ENV["ACME_PEBBLE_EAB_HMAC"]}"
        TOML
        domain = PebbleBench.domain
        table = <<-TOML
          [vault]
          file = "#{vault.file}"
          identity = "#{vault.identity}"
          age = "#{File.realpath(vault.program)}"
          TOML
        eab = %(eab = { kid_env = "BANC_EAB_KID", hmac_key_env = "BANC_EAB_HMAC" })
        with_webroot_bench(certificate([domain], "web"), account: eab, vault: table) do |bench|
          output, _ = bench.run!(0, "renew", "--apply", "--log=#{bench.path("log")}")
          bench.verify(domain, [domain])
          (output + File.read(bench.path("log"))).should_not contain(ENV["ACME_PEBBLE_EAB_HMAC"])
        end
      end
    end

    if ENV["PEBBLE_EAB_REQUIRED"]? == "1"
      it "EAB exigé mais absent de la configuration : message clair" do
        with_webroot_bench(certificate([PebbleBench.domain], "web"), account: "# sans eab") do |bench|
          bench.run!(1, "renew", "--apply")[1].should contain("ajoutez eab au compte « banc »")
        end
      end
    end

    # Les nonces refusés par Pebble s'ajoutent aux coupures.
    if ENV["PEBBLE_EAB_REQUIRED"]? != "1"
      it "coupures du réseau et erreurs 503 : l'émission aboutit" do
        domain = PebbleBench.domain
        with_webroot_bench(certificate([domain, "a.#{domain}"], "web")) do |bench|
          config = Bezel::Config.load(bench.path("bezel.toml"))
          flaky = FlakyTransport.new
          journal = Bezel::Journal.new(quiet: true)
          vault, store = Bezel::Vault.new(config.vault), bench.store
          renewal = Bezel::Renewal.new(store, vault, journal) do |account|
            Bezel::Authority.new(account, store, vault, journal, flaky, ->(_delay : Time::Span) { })
          end
          renewal.run(config.certificates).done?.should be_true
          flaky.cuts.should be > 1
          bench.verify(domain, [domain, "a.#{domain}"])
        end
      end
    end

    it "autorité inconnue du système : la racine est à donner" do
      with_webroot_bench(certificate([PebbleBench.domain], "web")) do |bench|
        config = bench.path("bezel.toml")
        File.write(config, File.read_lines(config).reject(&.starts_with?("ca_file")).join('\n'))
        _, errors = bench.run!(1, "renew", "--apply")
        errors.should contain("échec TLS")
        errors.should contain("ca_file")
        # Aucune commande n'a été passée : rien ne retarde l'essai suivant.
        JSON.parse(bench.run!(0, "list", "-j")[0])[0]["last_failure"]["retry_at"].raw.should be_nil
      end
    end
  end
end

private def challenge_server(action : String, data) : Nil
  HTTP::Client.post("#{ENV["ACME_PEBBLE_CHALLTESTSRV"]}/#{action}", body: data.to_json).success?.should be_true
end

# Valeurs du TXT *name* chez le serveur DNS du banc.
private def txt_records(name : String) : Array(String)
  host, _, port = ENV["ACME_PEBBLE_DNS"].rpartition(':')
  output = IO::Memory.new
  Process.run("dig", ["@#{host}", "-p", port, "+short", "TXT", "#{name}."], output: output).success?.should be_true
  output.to_s.lines.select(&.starts_with?('"'))
end
