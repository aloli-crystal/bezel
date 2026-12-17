require "./spec_helper"

private module Auxiliary
  # Compilé au premier usage, comme `FakeService.program`.
  class_getter program : Program { Program.new(File.join(Program::ROOT, "spec", "support", "teardown.cr")) }
end

# Lance *mode*, donne le processus au bloc une fois prêt, et rend son code de
# sortie et son journal.
private def teardown(mode : String, option = "", program = Auxiliary.program.path, &) : {Int32, Array(String)}
  with_tmpdir do |dir|
    log = File.join(dir, "log")
    process = Process.new(program, [mode, log, option],
      output: Process::Redirect::Pipe, error: Process::Redirect::Pipe)
    process.output.gets.should eq("ready")
    yield process, log
    {process.wait.exit_code, File.exists?(log) ? File.read_lines(log) : [] of String}
  end
end

private ALL = ["interne debut", "interne fin", "externe debut", "externe fin"]

describe Bezel::Teardown do
  it "un second signal n'interrompt pas le nettoyage et ne change pas le code de sortie" do
    code, log = teardown("wait") do |process|
      process.signal(Signal::TERM)
      sleep 100.milliseconds
      process.signal(Signal::INT)
      process.signal(Signal::TERM)
    end
    log.should eq(ALL)
    code.should eq(143)
  end

  it "un signal pendant le nettoyage en attend la fin, et rien d'autre n'est fait" do
    code, log = teardown("ending") do |process, path|
      100.times { File.exists?(path) ? break : sleep(5.milliseconds) }
      process.signal(Signal::TERM)
    end
    log.should eq(ALL)
    code.should eq(143)
  end

  it "respecte un SIGHUP ignoré au lancement, comme sous nohup" do
    with_tmpdir do |dir|
      nohup = write_script(File.join(dir, "nohup"), %(trap '' HUP\nexec "#{Auxiliary.program.path}" "$@"))
      code, log = teardown("short", program: nohup, &.signal(Signal::HUP))
      log.should eq(["garde", "suite"])
      code.should eq(0)
      code, log = teardown("short", program: nohup, &.signal(Signal::TERM))
      log.should eq(["garde"])
      code.should eq(143)
    end
  end

  it "nettoie tout et sort même si la sortie d'erreur est un tube rompu" do
    code, log = teardown("failing", &.error.close)
    log.should eq(["cleanup 2", "cleanup 1", "suite"])
    code.should eq(0)
    code, log = teardown("failing", "wait") do |process|
      process.error.close
      process.signal(Signal::TERM)
    end
    log.should eq(["cleanup 2", "cleanup 1"])
    code.should eq(143)
  end
end
