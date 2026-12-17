require "./spec_helper"

private def expect_command_error(key : String, &) : Bezel::CommandError
  error = expect_raises(Bezel::CommandError) { yield }
  error.key.should eq(key)
  error
end

describe Bezel::Runner do
  it "transmet les arguments tels quels, sans interpréteur" do
    with_tmpdir do |dir|
      file = File.join(dir, "args")
      script = write_script(File.join(dir, "run"), %(printf '%s|' "$@" > "#{file}"))
      Bezel::Runner.run([script, "a b", "$(id)", "; ls", "*", ""])
      File.read(file).should eq("a b|$(id)|; ls|*||")
    end
  end

  it "reconstruit l'environnement : aucune variable de Bezel n'y arrive par accident" do
    ENV["BEZEL_SPEC_TOKEN"] = "secret"
    output = Bezel::Runner.capture(["/usr/bin/env"], "", {"ASKED_FOR" => "oui"})
    output.should contain("ASKED_FOR=oui")
    output.should contain("PATH=#{Bezel::Runner::PATH}\n")
    output.should_not contain("BEZEL_SPEC_TOKEN")
  ensure
    ENV.delete("BEZEL_SPEC_TOKEN")
  end

  it "donne l'entrée standard et rend la sortie standard" do
    text = "ligne\n" * 50_000
    Bezel::Runner.capture(["/bin/cat"], text).should eq(text)
    # Un programme qui ne lit pas son entrée ne bloque ni ne casse rien.
    Bezel::Runner.capture(["/usr/bin/true"], text).should eq("")
    # Une sortie trop longue arrête le programme, sans attendre le délai.
    elapsed = Time.measure do
      expect_command_error("command.failed") { Bezel::Runner.capture(["/bin/cat"], "a" * (3 << 20), timeout: 10.seconds) }
    end
    elapsed.should be < 5.seconds
  end

  it "signale un échec par son code, sans les arguments ni la sortie" do
    with_tmpdir do |dir|
      script = write_script(File.join(dir, "fail"), "echo s3cr3t; echo s3cr3t >&2; exit 3")
      error = expect_command_error("command.failed") { Bezel::Runner.run([script, "s3cr3t-arg"]) }
      error.params["status"].should eq("3")
      "#{error.message} #{error.localized}".should_not contain("s3cr3t")
      expect_command_error("command.failed") { Bezel::Runner.capture([script], "") }
    end
  end

  it "arrête un programme trop long, même s'il ignore SIGTERM" do
    with_tmpdir do |dir|
      pid = File.join(dir, "pid")
      script = write_script(File.join(dir, "stubborn"), %(trap '' TERM\necho $$ > "#{pid}"\nwhile :; do sleep 0.1; done))
      expect_command_error("command.timeout") { Bezel::Runner.run([script], timeout: 300.milliseconds) }
      Process.exists?(File.read(pid).strip.to_i64).should be_false
    end
  end

  it "arrête aussi ce que le programme a lancé" do
    with_tmpdir do |dir|
      effect = File.join(dir, "effect")
      child = write_script(File.join(dir, "child"), %(sleep 1\necho fait > "#{effect}"))
      parent = write_script(File.join(dir, "parent"), %("#{child}"\ntrue))
      background = write_script(File.join(dir, "background"), %("#{child}" &\nwait))
      [parent, background].each do |script|
        expect_command_error("command.timeout") { Bezel::Runner.run([script], timeout: 200.milliseconds) }
        expect_command_error("command.timeout") { Bezel::Runner.capture([script], "", timeout: 200.milliseconds) }
      end
      sleep 1.2.seconds
      File.exists?(effect).should be_false
    end
  end

  it "signale un programme qui ne démarre pas, quelle qu'en soit la cause" do
    expect_command_error("command.not_started") { Bezel::Runner.run(["/usr/bin/true", "a\0b"]) }
    {RLIMIT_NPROC, LibC::RLIMIT_NOFILE}.each do |resource|
      old = change_limit(resource, LibC::RlimT.new(1))
      begin
        expect_command_error("command.not_started") { Bezel::Runner.run(["/usr/bin/true"]) }
      ensure
        change_limit(resource, old)
      end
    end
    Bezel::Runner.run(["/usr/bin/true"])
  end

  it "détache le programme du terminal, sans lui donner les fichiers ni les signaux de Bezel" do
    with_tmpdir do |dir|
      script = write_script(File.join(dir, "run"), %(kill -0 -$$ && echo groupe\nls /dev/fd\nsh -c 'kill -PIPE $$; echo ignore'\necho fin))
      File.open(script) do
        lines = Bezel::Runner.capture([script], "").lines.map(&.strip)
        lines.shift.should eq("groupe")
        # 3 et plus : ceux de `ls`.
        lines.pop.should eq("fin")
        lines.should_not contain("ignore")
        lines.size.should be <= 5
      end
    end
  end

  it "n'attend pas un service lancé en arrière-plan par la commande" do
    with_tmpdir do |dir|
      script = write_script(File.join(dir, "daemon"), "sleep 5 &")
      elapsed = Time.measure { Bezel::Runner.run([script]) }
      elapsed.should be < 4.seconds
    end
  end

  it "refuse un chemin relatif, un programme absent, non exécutable ou modifiable par d'autres" do
    with_tmpdir do |dir|
      path = File.join(dir, "file")
      ["true", path, dir].each do |program|
        expect_command_error("command.not_found") { Bezel::Runner.run([program]) }
      end
      File.write(path, "#!/bin/sh\n", perm: 0o644)
      expect_command_error("command.not_found") { Bezel::Runner.run([path]) }
      [0o757, 0o775].each do |mode|
        File.chmod(path, mode)
        expect_command_error("command.permissions") { Bezel::Runner.run([path]) }
      end
      File.write(path, "#!/nonexistent/interpreter\n")
      File.chmod(path, 0o755)
      expect_command_error("command.not_started") { Bezel::Runner.run([path]) }
    end
  end
end
