require "file_utils"

# Un programme compilé une seule fois par suite de tests, puis lancé autant
# de fois qu'il faut.
class Program
  # Racine du dépôt.
  ROOT = File.expand_path("../..", __DIR__)

  getter path : String

  def initialize(source : String)
    directory = File.tempname("bezel-spec")
    Dir.mkdir(directory, 0o700)
    at_exit { FileUtils.rm_rf(directory) }
    @path = File.join(directory, "program")
    output = IO::Memory.new
    status = Process.run("crystal", ["build", "--no-color", source, "-o", @path],
      output: output, error: output, chdir: ROOT)
    raise "#{source} ne compile pas :\n#{output}" unless status.success?
  end

  # La ligne de commande de Bezel.
  class_getter cli : Program { new(File.join(ROOT, "src", "cli.cr")) }

  # Lance le programme dans une locale donnée, quel que soit l'environnement
  # de la suite, et rend {code de sortie, sortie standard, sortie d'erreur}.
  def run(args = [] of String, locale = "fr_FR.UTF-8", env = {} of String => String) : {Int32, String, String}
    stdout_buf = IO::Memory.new
    stderr_buf = IO::Memory.new
    variables = {"LC_ALL" => locale, "BEZEL_LOCALES_DIR" => "/nonexistent"}.merge(env)
    status = Process.run(path, args, env: variables, output: stdout_buf, error: stderr_buf)
    {status.exit_code, stdout_buf.to_s, stderr_buf.to_s}
  end
end

# Répertoire temporaire, supprimé à la fin du bloc.
def with_tmpdir(&)
  path = File.tempname("bezel-spec")
  Dir.mkdir(path, 0o700)
  begin
    yield path
  ensure
    FileUtils.rm_rf(path)
  end
end
