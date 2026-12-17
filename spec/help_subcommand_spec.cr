# Spec d'intégration de la ligne de commande : lance le binaire compilé
# depuis `src/cli.cr`.

require "./spec_helper"

private def run_cli(args = [] of String, locale = "fr_FR.UTF-8") : {Int32, String, String}
  Program.cli.run(args, locale)
end

describe "bezel (ligne de commande)" do
  %w[help -h --help].each do |variant|
    it "`#{variant}` imprime l'usage global" do
      code, out_text, err_text = run_cli([variant])
      code.should eq(0)
      out_text.should contain("Usage : bezel")
      err_text.should be_empty
    end
  end

  %w[-v --version].each do |variant|
    it "`#{variant}` imprime la version de shard.yml" do
      code, out_text, err_text = run_cli([variant])
      code.should eq(0)
      out_text.should eq("bezel #{Bezel::VERSION}\n")
      err_text.should be_empty
    end
  end

  it "`help <inconnu>` échoue avec un message clair" do
    code, out_text, err_text = run_cli(["help", "foobar"])
    code.should eq(1)
    out_text.should be_empty
    err_text.should contain("Aide indisponible pour « foobar »")
  end

  it "une sous-commande inconnue échoue avec un message clair" do
    code, out_text, err_text = run_cli(["foobar"])
    code.should eq(1)
    out_text.should be_empty
    err_text.should contain("sous-commande inconnue « foobar »")
  end

  it "une option inconnue échoue avec un message clair" do
    code, out_text, err_text = run_cli(["--foobar"])
    code.should eq(1)
    out_text.should be_empty
    err_text.should contain("Option inconnue : --foobar")
  end

  it "l'absence de sous-commande est une erreur" do
    code, out_text, err_text = run_cli
    code.should eq(1)
    out_text.should be_empty
    err_text.should contain("aucune sous-commande")
  end

  it "une locale anglaise ou absente donne l'anglais" do
    ["en_US.UTF-8", "C", "de_DE.UTF-8"].each do |locale|
      _, out_text, _ = run_cli(["help"], locale)
      out_text.should contain("Usage: bezel SUBCOMMAND")
      out_text.should contain("Show the version")
    end
  end

  {"check" => "check", "c" => "check", "issue" => "issue", "i" => "issue", "list" => "list", "l" => "list",
   "providers" => "providers", "p" => "providers", "register" => "register", "rg" => "register",
   "renew" => "renew", "r" => "renew", "sample" => "sample", "s" => "sample"}.each do |topic, command|
    it "`help #{topic}` décrit la sous-commande" do
      code, out_text, _ = run_cli(["help", topic])
      code.should eq(0)
      out_text.should contain("Usage : bezel #{command}")
    end
  end

  %w[sample s].each do |name|
    it "`#{name}` affiche l'exemple de configuration" do
      run_cli([name]).should eq({0, File.read(File.join(Program::ROOT, "examples", "bezel.toml")), ""})
    end
  end

  it "une option sans valeur et un argument en trop échouent" do
    run_cli(["check", "--config"])[2].should contain("--config attend une valeur")
    code, _, err_text = run_cli(["check", "foobar"])
    code.should eq(1)
    err_text.should contain("argument inattendu « foobar »")
  end

  it "toute option longue a une forme courte" do
    options = run_cli(["help"])[1].lines.select(&.matches?(/\A    -/))
    options.size.should eq(10)
    options.reject(&.matches?(/\A    -\w( \w+)?, --/)).should be_empty
  end

  describe "issue, renew, register et list" do
    it "refusent une option sans effet, un nom inconnu ou manquant" do
      with_tmpdir do |dir|
        path = File.join(dir, "bezel.toml")
        File.write(path, <<-TOML)
          [accounts.le]
          directory = "https://acme.invalid/directory"
          [solvers.web]
          type = "webroot"
          webroot = "/nonexistent"
          [[certificates]]
          domains = ["example.net"]
          account = "le"
          solver = "web"
          TOML
        common = ["-c", path, "-s", dir]
        {
          ["list", "--apply"]             => "--apply n'a pas d'effet avec list",
          ["issue", "example.net", "-r5"] => "--random-delay n'a pas d'effet avec issue",
          ["register", "--force"]         => "--force n'a pas d'effet avec register",
          ["renew", "-r", "demain"]       => "de 0 à 86400",
          ["issue"]                       => "nommez au moins un certificat",
          ["renew", "--force"]            => "nommez au moins un certificat",
          ["renew", "autre.example.net"]  => "(connus : example.net)",
          ["register", "autre"]           => "(connus : le)",
        }.each do |args, message|
          code, out_text, err_text = run_cli(args + common)
          code.should eq(1)
          out_text.should be_empty
          err_text.should contain(message)
        end

        # La simulation prévient que les conditions ne sont pas acceptées.
        code, out_text, err_text = run_cli(["r", "-l", File.join(dir, "log")] + common)
        code.should eq(0)
        out_text.should contain("accept_terms")
        err_text.should be_empty
        run_cli(["rg"] + common)[0].should eq(0)
        Dir.children(dir).should eq(["bezel.toml"])

        run_cli(["l"] + common)[1].should contain("absent")
        JSON.parse(run_cli(["l", "-j"] + common)[1])[0]["state"].should eq("absent")
      end
    end

    it "sans certificat, il n'y a rien à faire" do
      with_tmpdir do |dir|
        path = File.join(dir, "bezel.toml")
        File.write(path, "")
        run_cli(["renew", "--apply", "-c", path, "-s", dir])[0].should eq(2)
        run_cli(["list", "--json", "-c", path, "-s", dir]).should eq({0, "[]\n", ""})
      end
    end
  end

  describe "check" do
    it "accepte une configuration valide et ne crée pas l'état" do
      with_tmpdir do |dir|
        example = File.join(Program::ROOT, "examples", "bezel.toml")
        [["check", "-c", example, "-s", dir], ["c", "--config=#{example}", "--state-dir=#{dir}"]].each do |args|
          code, out_text, err_text = run_cli(args)
          code.should eq(0)
          out_text.should contain("configuration valide, 0 certificat\n")
          out_text.should contain("aucun état enregistré")
          err_text.should be_empty
        end
        Dir.children(dir).should be_empty
      end
    end

    it "signale une configuration fautive et un état fautif" do
      with_tmpdir do |dir|
        path = File.join(dir, "bezel.toml")
        File.write(path, "version = 1\nversoin = 1\n")
        code, out_text, err_text = run_cli(["check", "-c", path, "-s", dir])
        code.should eq(1)
        out_text.should be_empty
        err_text.should contain("Erreur : versoin : clé inconnue")

        File.write(path, "")
        File.symlink("/etc", File.join(dir, "bezel"))
        code, _, err_text = run_cli(["check", "-c", path, "-s", dir])
        code.should eq(1)
        err_text.should contain("lien symbolique refusé")
      end
    end
  end
end
