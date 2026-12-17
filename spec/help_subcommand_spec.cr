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

  {"check" => "check", "c" => "check", "providers" => "providers", "p" => "providers", "sample" => "sample", "s" => "sample"}.each do |topic, command|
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
