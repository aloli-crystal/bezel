# Point d'entrée de la commande `bezel` (cible `bezel` de `shard.yml`).
#
# Conventions de l'organisation : l'aide répond à `help`, `-h` et
# `--help`, et toute option longue a une forme courte.
#
# Aucun texte destiné à l'utilisateur n'est écrit ici : ajoutez une clé
# dans `src/bezel/locales/` et appelez `Bezel::Messages.t`.

require "option_parser"
require "./bezel"

alias Messages = Bezel::Messages

parser = OptionParser.new do |op|
  op.banner = Messages.t("cli.usage")

  op.on("-v", "--version", Messages.t("cli.option.version")) do
    puts "bezel #{Bezel::VERSION}"
    exit 0
  end
  op.on("-h", "--help", Messages.t("cli.option.help")) do
    puts op
    exit 0
  end

  op.invalid_option do |flag|
    STDERR.puts Messages.t("cli.unknown_option", option: flag)
    STDERR.puts op
    exit 1
  end
  op.missing_option do |flag|
    STDERR.puts Messages.t("cli.missing_argument", option: flag)
    STDERR.puts op
    exit 1
  end
end

positional = [] of String
parser.unknown_args { |args| positional = args }
parser.parse(ARGV)

case command = positional.first?
when nil
  STDERR.puts Messages.t("cli.missing_command")
  STDERR.puts parser
  exit 1
when "help"
  if topic = positional[1]?.presence
    STDERR.puts Messages.t("cli.no_help_topic", topic: topic)
    STDERR.puts Messages.t("cli.help_hint")
    exit 1
  end
  puts parser
else
  STDERR.puts Messages.t("cli.unknown_command", command: command)
  STDERR.puts parser
  exit 1
end
