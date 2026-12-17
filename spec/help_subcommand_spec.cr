# Spec d'intégration de la ligne de commande : compile `src/cli.cr` une
# fois, puis lance le binaire. Un échec de compilation fait échouer
# chaque exemple, avec la sortie du compilateur.

require "./spec_helper"
require "file_utils"

private TMP_DIR    = File.join(__DIR__, "tmp")
private CLI_BINARY = File.join(TMP_DIR, "bezel-help-test")

private class CliBuild
  class_property error : String? = "binaire non compilé"
end

# Lance le binaire et rend {code de sortie, sortie standard, sortie d'erreur}.
private def run_cli(args : Array(String) = [] of String) : {Int32, String, String}
  if error = CliBuild.error
    fail "src/cli.cr ne compile pas :\n#{error}"
  end
  stdout_buf = IO::Memory.new
  stderr_buf = IO::Memory.new
  status = Process.run(CLI_BINARY, args, output: stdout_buf, error: stderr_buf)
  {status.exit_code, stdout_buf.to_s, stderr_buf.to_s}
end

describe "bezel (ligne de commande)" do
  before_all do
    Dir.mkdir_p(TMP_DIR)
    source = File.join(__DIR__, "..", "src", "cli.cr")
    output = IO::Memory.new
    status = Process.run("crystal", ["build", "--no-color", source, "-o", CLI_BINARY],
      output: output, error: output)
    CliBuild.error = status.success? ? nil : output.to_s
  end

  after_all do
    FileUtils.rm_rf(TMP_DIR)
  end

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
end
