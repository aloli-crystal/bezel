require "http/client"
require "./spec_helper"

private LOCALHOST = "127.0.0.1"

private def get(port : Int32, path : String, method = "GET", host = LOCALHOST) : HTTP::Client::Response
  client = HTTP::Client.new(host.strip("[]"), port)
  client.read_timeout = 5.seconds
  client.exec(method, path)
ensure
  client.try(&.close)
end

# Donne au bloc de quoi abaisser à 1 la limite *resource* pour 400 ms. Elle est
# rétablie au plus tard à la fin du bloc.
private def starve(resource : Int32, &)
  old = nil
  lower = -> do
    limit = old = change_limit(resource, LibC::RlimT.new(1))
    spawn do
      sleep 400.milliseconds
      change_limit(resource, limit)
      old = nil
    end
    nil
  end
  yield lower
ensure
  old.try { |limit| change_limit(resource, limit) }
end

# Erreur du solveur levée par le bloc, s'il y en a une.
private def refusal(&) : Bezel::SolverError?
  yield
  nil
rescue ex : Bezel::SolverError
  ex
end

# Vrai si l'autre côté a fermé la connexion.
private def closed?(socket : TCPSocket) : Bool
  socket.read_timeout = 100.milliseconds
  socket.read_byte.nil?
rescue IO::TimeoutError
  false
rescue IO::Error
  true
end

private def standalone(port : Int32, stop = nil, start = nil, addresses = ["127.0.0.1"], *,
                       timeout = 10.seconds, pause = 20.milliseconds, patience = 3.seconds)
  settings = Bezel::Config::Standalone.new("seul", addresses, port,
    stop.try { |path| [path] }, start.try { |path| [path] })
  Bezel::Solvers::Standalone.new(settings, pause: pause, patience: patience, timeout: timeout)
end

private def listening?(port : Int32, address = LOCALHOST) : Bool
  socket = TCPSocket.new(address, port)
  socket.remote_address
  socket.close
  true
rescue IO::Error
  socket.try(&.close)
  false
end

# Un service qui tient un port, avec ses commandes d'arrêt et de relance, et
# un journal des commandes reçues.
private class FakeService
  # Compilé au premier usage : les specs s'exécutent à la sortie du
  # programme, après la suppression de ce qui serait créé d'avance.
  class_getter program : Program { Program.new(File.join(Program::ROOT, "spec", "support", "service.cr")) }

  getter port : Int32
  getter stop : String
  getter start : String

  def initialize(@dir : String, start_body : String? = nil, stop_body : String? = nil, @address = "127.0.0.1")
    @port = free_port
    launch = %("#{FakeService.program.path}" serve #{@port} #{@address} >/dev/null 2>&1 & echo $! > "#{pid_file}")
    @stop = write_script(File.join(@dir, "stop"),
      %(echo stop >> "#{log_file}"\n#{stop_body || %(kill $(cat "#{pid_file}")\nsleep 0.1)}))
    @start = write_script(File.join(@dir, "start"), %(echo start >> "#{log_file}"\n#{start_body}\n#{launch}))
  end

  def pid_file : String
    File.join(@dir, "pid")
  end

  def log_file : String
    File.join(@dir, "log")
  end

  def log : Array(String)
    File.exists?(log_file) ? File.read_lines(log_file) : [] of String
  end

  # Démarre le service pour la durée du bloc, et n'en laisse aucun derrière.
  def run(&)
    Process.run(@start)
    100.times { listening?(@port, @address) ? break : sleep(50.milliseconds) }
    listening?(@port, @address).should be_true
    File.delete(log_file)
    begin
      yield
    ensure
      Process.run("/bin/sh", ["-c", %(kill $(cat "$1")), "sh", pid_file])
    end
  end
end

private def expect_solver_error(key : String, &)
  expect_raises(Bezel::SolverError) { yield }.key.should eq(key)
end

describe Bezel::Solvers::Standalone do
  it "ne répond qu'au jeton attendu, puis libère le port" do
    port = free_port
    one, two = fake_challenge(1), fake_challenge(2)
    standalone(port).solve([one, two]) do
      [one, two].each do |challenge|
        response = get(port, "/.well-known/acme-challenge/#{challenge.token}")
        response.status_code.should eq(200)
        response.body.should eq(challenge.key_authorization)
        response.headers["Connection"].should eq("close")
      end
      path = "/.well-known/acme-challenge/"
      [path, "#{path}autre", "#{path}../acme-challenge/#{one.token}", "/#{one.token}", one.token.rjust(60, '/'), "/"].each do |other|
        get(port, other).status_code.should eq(404)
      end
      get(port, "#{path}#{one.token}", "POST").status_code.should eq(404)
      get(port, "#{path}#{one.token}", "HEAD").body.should be_empty
    end
    listening?(port).should be_false
  end

  it "écoute en IPv4 et en IPv6" do
    port = free_port
    challenge = fake_challenge
    standalone(port, addresses: ["127.0.0.1", "::1"]).solve([challenge]) do
      ["127.0.0.1", "[::1]"].each do |host|
        get(port, "/.well-known/acme-challenge/#{challenge.token}", host: host).body.should eq(challenge.key_authorization)
      end
    end
  end

  it "arrête le service une fois, et le relance une fois, pour plusieurs défis" do
    with_tmpdir do |dir|
      service = FakeService.new(dir)
      service.run do
        solver = standalone(service.port, service.stop, service.start)
        solver.solve([fake_challenge(1), fake_challenge(2)]) do
          get(service.port, "/").status_code.should eq(404)
        end.should be_empty
        service.log.should eq(["stop", "start"])
        listening?(service.port).should be_true
      end
    end
  end

  it "fait de même sans `solve`, tant qu'une preuve reste publiée" do
    with_tmpdir do |dir|
      service = FakeService.new(dir)
      service.run do
        solver = standalone(service.port, service.stop, service.start)
        challenges = [fake_challenge(1), fake_challenge(2)]
        challenges.each { |item| solver.present(item.domain, item.token, item.key_authorization) }
        challenges.each { |item| solver.cleanup(item.domain, item.token, item.key_authorization) }
        solver.cleanup("example.net", challenges.first.token, "")
        service.log.should eq(["stop", "start"])
        listening?(service.port).should be_true
      end
    end
  end

  it "relance le service après un échec de la validation" do
    with_tmpdir do |dir|
      service = FakeService.new(dir)
      service.run do
        expect_raises(Exception, "refus") do
          standalone(service.port, service.stop, service.start).solve([fake_challenge]) { raise "refus" }
        end
        service.log.should eq(["stop", "start"])
        listening?(service.port).should be_true
      end
    end
  end

  it "relance le service quand son arrêt échoue ou que le port reste pris" do
    with_tmpdir do |dir|
      service = FakeService.new(dir, stop_body: "exit 1")
      service.run do
        settings = Bezel::Config::Standalone.new("seul", ["127.0.0.1"], service.port, [service.stop], [service.start])
        solver = Bezel::Solvers::Standalone.new(settings, pause: 20.milliseconds, patience: 200.milliseconds)
        expect_raises(Bezel::CommandError) { solver.solve([fake_challenge]) { } }.key.should eq("command.failed")
        service.log.should contain("start")
      end
    end
  end

  it "continue si la commande d'arrêt échoue mais que le port est libre" do
    with_tmpdir do |dir|
      stop = write_script(File.join(dir, "stop"), "exit 1")
      port = free_port
      called = false
      solver = standalone(port, stop, "/usr/bin/true")
      solver.warn = ->(_warning : Bezel::Error) { nil }
      solver.solve([fake_challenge]) { called = true }.should be_empty
      called.should be_true
    end
  end

  it "recommence une relance qui échoue" do
    with_tmpdir do |dir|
      marker = File.join(dir, "marker")
      body = %([ -e "#{marker}" ] && { rm "#{marker}"; exit 1; })
      service = FakeService.new(dir, start_body: body)
      service.run do
        File.write(marker, "")
        standalone(service.port, service.stop, service.start).solve([fake_challenge]) { }.should be_empty
        service.log.should eq(["stop", "start", "start"])
        listening?(service.port).should be_true
      end
    end
  end

  it "signale un service qui ne revient pas, même si sa commande réussit" do
    ["exit 1", "exit 0"].each do |body|
      with_tmpdir do |dir|
        service = FakeService.new(dir)
        service.run do
          start = write_script(File.join(dir, "broken"), body)
          settings = Bezel::Config::Standalone.new("seul", ["127.0.0.1"], service.port, [service.stop], [start])
          solver = Bezel::Solvers::Standalone.new(settings, pause: 10.milliseconds, patience: 100.milliseconds)
          reported = [] of Bezel::Error
          solver.report = ->(error : Bezel::Error) { reported << error; nil }
          failures = solver.solve([fake_challenge]) { }
          failures.map(&.key).should eq(["solver.service_down"])
          reported.should eq(failures)
          failures.first.localized.should contain(start)
        end
      end
    end
  end

  it "refuse un port pris quand rien ne permet de le libérer" do
    server = TCPServer.new("127.0.0.1", 0)
    expect_solver_error("solver.port_unavailable") do
      standalone(server.local_address.port).solve([fake_challenge]) { }
    end
  ensure
    server.try(&.close)
  end

  it "n'arrête pas le service si l'adresse est inutilisable de toute façon" do
    with_tmpdir do |dir|
      log = File.join(dir, "log")
      script = write_script(File.join(dir, "command"), %(echo called >> "#{log}"))
      expect_solver_error("solver.port_unavailable") do
        standalone(free_port, script, script, ["192.0.2.1"]).solve([fake_challenge]) { }
      end
      File.exists?(log).should be_false
    end
  end

  it "attend la fin d'une commande d'arrêt trop longue, et de ce qu'elle a lancé, avant de relancer" do
    with_tmpdir do |dir|
      kill = write_script(File.join(dir, "kill"), %(sleep 1\nkill $(cat "#{File.join(dir, "pid")}")))
      service = FakeService.new(dir, stop_body: %("#{kill}"\ntrue))
      service.run do
        solver = standalone(service.port, service.stop, service.start, timeout: 200.milliseconds)
        # Le service n'est pas arrêté : le port reste pris.
        expect_raises(Bezel::CommandError) { solver.solve([fake_challenge]) { } }.key.should eq("command.timeout")
        sleep 1.2.seconds
        listening?(service.port).should be_true
      end
    end
  end

  it "attend que le port soit libre avant de relancer, même après un arrêt en échec" do
    with_tmpdir do |dir|
      kill = write_script(File.join(dir, "kill"), %(sleep 0.7\nkill $(cat "#{File.join(dir, "pid")}")))
      late = %("#{kill}" >/dev/null 2>&1 &)
      service = FakeService.new(dir, stop_body: %(#{late}\nexit 1))
      service.run do
        solver = standalone(service.port, service.stop, service.start, patience: 500.milliseconds)
        expect_raises(Bezel::CommandError) { solver.solve([fake_challenge]) { } }
        sleep 500.milliseconds
        service.log.should eq(["stop", "start"])
        listening?(service.port).should be_true
      end
    end
  end

  it "relance encore si un arrêt hors de portée coupe le service après sa relance" do
    with_tmpdir do |dir|
      pid = File.join(dir, "pid")
      late = %("#{FakeService.program.path}" late 1.9 "#{pid}" >/dev/null 2>&1 &)
      service = FakeService.new(dir, stop_body: %(#{late}\nkill $(cat "#{pid}")\nsleep 30))
      service.run do
        solver = standalone(service.port, service.stop, service.start, timeout: 1.second, pause: 300.milliseconds)
        solver.solve([fake_challenge]) { }.should be_empty
        service.log.should eq(["stop", "start", "start"])
        listening?(service.port).should be_true
      end
    end
  end

  it "essaie encore la relance quand le système manque de processus ou de descripteurs" do
    # Sans descripteur, l'état du port est inconnu : les essais attendent, même
    # s'ils se suivent de près.
    { {RLIMIT_NPROC, 300.milliseconds}, {LibC::RLIMIT_NOFILE, 50.milliseconds} }.each do |resource, pause|
      with_tmpdir do |dir|
        service = FakeService.new(dir)
        service.run do
          solver = standalone(service.port, service.stop, service.start, pause: pause)
          failures = starve(resource) { |lower| solver.solve([fake_challenge]) { lower.call } }
          failures.should be_empty
          listening?(service.port).should be_true
        end
      end
    end
  end

  it "ferme avant la relance toutes les connexions acceptées, et en limite le nombre" do
    port = free_port
    clients = [] of TCPSocket
    challenge = fake_challenge
    standalone(port).solve([challenge]) do
      # Plusieurs requêtes à la fois, comme les validations parallèles d'une
      # autorité.
      answers = Channel(String).new
      5.times { spawn { answers.send(get(port, "/.well-known/acme-challenge/#{challenge.token}").body) } }
      Array.new(5) { answers.receive }.uniq.should eq([challenge.key_authorization])
      80.times { clients << TCPSocket.new("127.0.0.1", port) }
      get(port, "/.well-known/acme-challenge/#{challenge.token}").body.should eq(challenge.key_authorization)
      closed?(clients.first).should be_true
      closed?(clients.last).should be_false
    end
    clients.all? { |client| closed?(client) }.should be_true
  ensure
    clients.try &.each(&.close)
  end

  it "surveille le service sur toutes les adresses de la machine" do
    addresses = Bezel::LocalAddresses.all
    addresses.should contain("127.0.0.1")
    address = addresses.find { |item| !item.includes?(':') && !item.starts_with?("127.") }
    pending! "cette machine n'a que l'adresse locale" unless address
    with_tmpdir do |dir|
      service = FakeService.new(dir, address: address)
      service.run do
        solver = standalone(service.port, service.stop, "/usr/bin/true", ["0.0.0.0"], patience: 200.milliseconds)
        solver.report = ->(_error : Bezel::Error) { nil }
        failures = solver.solve([fake_challenge]) { }
        failures.map(&.key).should eq(["solver.service_down"])
      end
    end
  end

  it "avertit si rien ne répondait avant l'arrêt, ou si l'arrêt est sans effet" do
    with_tmpdir do |dir|
      service = FakeService.new(dir, stop_body: "exit 0")
      warnings = [] of String
      solver = standalone(service.port, "/usr/bin/true", "/usr/bin/true")
      solver.warn = ->(warning : Bezel::Error) { warnings << warning.key; nil }
      solver.solve([fake_challenge]) { }.should be_empty
      warnings.should eq(["solver.nothing_listening"])
      service.run do
        warnings.clear
        solver = standalone(service.port, service.stop, "/usr/bin/true", ["0.0.0.0"], patience: 100.milliseconds)
        solver.warn = ->(warning : Bezel::Error) { warnings << warning.key; nil }
        # Linux refuse d'écouter sur toutes les adresses si l'une est prise.
        error = refusal { solver.solve([fake_challenge]) { } }
        error.try(&.key).should eq("solver.port_unavailable") if error
        warnings.should eq(["solver.still_listening"])
      end
    end
  end

  it "refuse avant l'arrêt du service une commande de relance qui serait refusée après" do
    with_tmpdir do |dir|
      service = FakeService.new(dir)
      service.run do
        File.chmod(service.start, 0o775)
        solver = standalone(service.port, service.stop, service.start)
        challenge = fake_challenge
        expect_raises(Bezel::CommandError) { solver.solve([challenge]) { } }.key.should eq("command.permissions")
        expect_raises(Bezel::CommandError) { solver.present(challenge.domain, challenge.token, challenge.key_authorization) }
        service.log.should be_empty
        listening?(service.port).should be_true
      end
    end
  end

  {Signal::TERM, Signal::INT, Signal::HUP}.each do |signal|
    it "relance le service après SIG#{signal}" do
      with_tmpdir do |dir|
        service = FakeService.new(dir)
        service.run do
          process = Process.new(FakeService.program.path, ["solve", service.port.to_s, service.stop, service.start, "wait"],
            output: Process::Redirect::Pipe)
          process.output.gets.should eq("ready")
          process.signal(signal)
          process.wait.exit_code.should eq(128 + signal.value)
          service.log.should eq(["stop", "start"])
          listening?(service.port).should be_true
        end
      end
    end
  end

  it "un signal pendant l'arrêt du service attend la fin de cet arrêt avant de relancer" do
    with_tmpdir do |dir|
      service = FakeService.new(dir, stop_body: %(sleep 1\nkill $(cat "#{File.join(dir, "pid")}")\nsleep 0.1\necho stopped >> "#{File.join(dir, "log")}"))
      service.run do
        process = Process.new(FakeService.program.path, ["solve", service.port.to_s, service.stop, service.start, "wait"])
        100.times { service.log.includes?("stop") ? break : sleep(50.milliseconds) }
        process.signal(Signal::TERM)
        process.wait.success?.should be_false
        service.log.should eq(["stop", "stopped", "start"])
        listening?(service.port).should be_true
      end
    end
  end

  it "relance le service quand une exception termine le processus" do
    with_tmpdir do |dir|
      service = FakeService.new(dir)
      service.run do
        status = Process.run(FakeService.program.path, ["solve", service.port.to_s, service.stop, service.start, "raise"])
        status.success?.should be_false
        listening?(service.port).should be_true
      end
    end
  end
end
