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
      script = write_script(File.join(dir, "slow"), "exec sleep 60")
      expect_command_error("command.timeout") { Bezel::Runner.run([script], timeout: 200.milliseconds) }
      expect_command_error("command.timeout") { Bezel::Runner.capture([script], "", timeout: 200.milliseconds) }
    end
  end

  it "n'attend pas un service lancé en arrière-plan par la commande" do
    with_tmpdir do |dir|
      script = write_script(File.join(dir, "daemon"), "sleep 5 &")
      elapsed = Time.measure { Bezel::Runner.run([script]) }
      elapsed.should be < 4.seconds
    end
  end

  it "refuse un chemin relatif, un programme absent, non exécutable ou modifiable par tous" do
    with_tmpdir do |dir|
      path = File.join(dir, "file")
      ["true", path, dir].each do |program|
        expect_command_error("command.not_found") { Bezel::Runner.run([program]) }
      end
      File.write(path, "#!/bin/sh\n", perm: 0o644)
      expect_command_error("command.not_found") { Bezel::Runner.run([path]) }
      File.chmod(path, 0o757)
      expect_command_error("command.world_writable") { Bezel::Runner.run([path]) }
      File.write(path, "#!/nonexistent/interpreter\n")
      File.chmod(path, 0o755)
      expect_command_error("command.not_started") { Bezel::Runner.run([path]) }
    end
  end
end
