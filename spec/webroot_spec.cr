require "./spec_helper"

private CHALLENGE = fake_challenge

private def webroot(dir : String) : Bezel::Solvers::Webroot
  Bezel::Solvers::Webroot.new(Bezel::Config::Webroot.new("web", dir))
end

private def present(solver, challenge = CHALLENGE)
  solver.present(challenge.domain, challenge.token, challenge.key_authorization)
end

private def cleanup(solver, challenge = CHALLENGE)
  solver.cleanup(challenge.domain, challenge.token, challenge.key_authorization)
end

private def mode(path : String) : Int32
  File.info(path).permissions.value.to_i32
end

private def expect_solver_error(key : String, &)
  expect_raises(Bezel::SolverError) { yield }.key.should eq(key)
end

describe Bezel::Solvers::Webroot do
  it "dépose une preuve lisible par le serveur web, quel que soit le umask, puis la retire" do
    with_tmpdir do |dir|
      solver = webroot(dir)
      old = LibC.umask(0o077)
      begin
        present(solver)
      ensure
        LibC.umask(old)
      end
      challenges = File.join(dir, ".well-known", "acme-challenge")
      path = File.join(challenges, CHALLENGE.token)
      File.read(path).should eq(CHALLENGE.key_authorization)
      mode(path).should eq(0o644)
      mode(challenges).should eq(0o755)
      mode(File.dirname(challenges)).should eq(0o755)
      Dir.children(challenges).should eq([CHALLENGE.token])

      cleanup(solver)
      Dir.children(challenges).should be_empty
      cleanup(solver)
    end
  end

  it "laisse en place les droits et les fichiers déjà là" do
    with_tmpdir do |dir|
      challenges = File.join(dir, ".well-known", "acme-challenge")
      Dir.mkdir_p(challenges)
      File.chmod(challenges, 0o750)
      other = File.join(challenges, "autre")
      File.write(other, "autre")
      webroot(dir).solve([fake_challenge(1), fake_challenge(2)]) do
        Dir.children(challenges).size.should eq(3)
      end
      Dir.children(challenges).should eq(["autre"])
      mode(challenges).should eq(0o750)
    end
  end

  it "ne retire pas un fichier qui a pris la place du sien, ni une preuve qu'il n'a pas déposée" do
    with_tmpdir do |dir|
      solver = webroot(dir)
      path = File.join(dir, ".well-known", "acme-challenge", CHALLENGE.token)
      present(solver)
      cleanup(webroot(dir))
      File.exists?(path).should be_true
      File.write("#{path}.new", "autre")
      File.rename("#{path}.new", path)
      cleanup(solver)
      File.read(path).should eq("autre")
    end
  end

  it "refuse un lien symbolique sous la racine, et l'accepte pour la racine" do
    with_tmpdir do |dir|
      target = File.join(dir, "cible")
      root = File.join(dir, "racine")
      Dir.mkdir(target)
      Dir.mkdir(root)
      File.symlink(target, File.join(root, ".well-known"))
      expect_solver_error("solver.symlink") { present(webroot(root)) }
      File.delete(File.join(root, ".well-known"))
      Dir.mkdir(File.join(root, ".well-known"))
      File.symlink(target, File.join(root, ".well-known", "acme-challenge"))
      expect_solver_error("solver.symlink") { present(webroot(root)) }
      Dir.children(target).should be_empty

      File.symlink(target, File.join(dir, "lien"))
      present(webroot(File.join(dir, "lien")))
      File.exists?(File.join(target, ".well-known", "acme-challenge", CHALLENGE.token)).should be_true
    end
  end

  it "remplace un lien symbolique posé sous le nom du jeton, sans le suivre" do
    with_tmpdir do |dir|
      victim = File.join(dir, "victime")
      File.write(victim, "intact")
      challenges = File.join(dir, ".well-known", "acme-challenge")
      Dir.mkdir_p(challenges)
      path = File.join(challenges, CHALLENGE.token)
      File.symlink(victim, path)
      present(webroot(dir))
      File.read(victim).should eq("intact")
      File.symlink?(path).should be_false
    end
  end

  it "ne laisse pas de fichier temporaire après une erreur" do
    with_tmpdir do |dir|
      challenges = File.join(dir, ".well-known", "acme-challenge")
      Dir.mkdir_p(File.join(challenges, CHALLENGE.token))
      expect_solver_error("solver.webroot_failed") { present(webroot(dir)) }
      Dir.children(challenges).should eq([CHALLENGE.token])
    end
  end

  it "refuse un jeton qui n'est pas du base64url" do
    with_tmpdir do |dir|
      ["", "court", "../../../../etc/passwd-aaaaaaaa", "a" * 21, "#{"a" * 30}/b", "#{"a" * 30}\n"].each do |token|
        expect_solver_error("solver.invalid_token") { webroot(dir).present("example.net", token, "x") }
      end
      Dir.children(dir).should be_empty
    end
  end

  it "signale une racine absente ou qui n'est pas un répertoire" do
    with_tmpdir do |dir|
      expect_solver_error("solver.webroot_failed") { present(webroot(File.join(dir, "absent"))) }
      file = File.join(dir, "fichier")
      File.write(file, "")
      expect_solver_error("solver.webroot_failed") { present(webroot(file)) }
    end
  end
end
