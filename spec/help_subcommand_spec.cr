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
end
