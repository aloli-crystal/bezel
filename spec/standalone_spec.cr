require "http/client"
require "./spec_helper"

private def get(port : Int32, path : String, method = "GET", host = "127.0.0.1") : HTTP::Client::Response
  HTTP::Client.exec(method, "http://#{host}:#{port}#{path}")
end

private def standalone(port : Int32, stop = nil, start = nil, addresses = ["127.0.0.1"])
  settings = Bezel::Config::Standalone.new("seul", addresses, port,
    stop.try { |path| [path] }, start.try { |path| [path] })
  Bezel::Solvers::Standalone.new(settings, pause: 20.milliseconds, patience: 3.seconds)
end

private def listening?(port : Int32) : Bool
  socket = TCPSocket.new("127.0.0.1", port)
  begin
    socket.remote_address
  ensure
    socket.close
  end
  true
rescue IO::Error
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

  def initialize(@dir : String, start_body : String? = nil, stop_body : String? = nil)
    @port = free_port
    launch = %("#{FakeService.program.path}" serve #{@port} >/dev/null 2>&1 & echo $! > "#{pid_file}")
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
    100.times { listening?(@port) ? break : sleep(50.milliseconds) }
    listening?(@port).should be_true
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
      standalone(port, stop, "/usr/bin/true").solve([fake_challenge]) { called = true }.should be_empty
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
    begin
      expect_solver_error("solver.port_unavailable") do
        standalone(server.local_address.port).solve([fake_challenge]) { }
      end
    ensure
      server.close
    end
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
