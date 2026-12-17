# Point d'entrée de la commande `bezel` (cible `bezel` de `shard.yml`).
#
# Conventions de l'organisation : l'aide répond à `help`, `-h` et
# `--help`, et toute option longue a une forme courte.
#
# Les textes destinés à l'utilisateur sont encore écrits en dur : ils
# passeront par `Bezel::Messages` dans le lot L6c. N'en ajoutez pas
# d'ici là.

require "option_parser"
require "./bezel"

parser = OptionParser.new do |op|
  op.banner = <<-BANNER
    Usage : bezel SOUS-COMMANDE [options]

    Options globales :
    BANNER

  op.on("-v", "--version", "Affiche la version") do
    puts "bezel #{Bezel::VERSION}"
    exit 0
  end
  op.on("-h", "--help", "Affiche cette aide") do
    puts op
    exit 0
  end

  op.invalid_option do |flag|
    STDERR.puts "Option inconnue : #{flag}"
    STDERR.puts op
    exit 1
  end
end

positional = [] of String
parser.unknown_args { |args| positional = args }
parser.parse(ARGV)

case command = positional.first?
when nil
  STDERR.puts "Erreur : aucune sous-commande spécifiée"
  STDERR.puts parser
  exit 1
when "help"
  if topic = positional[1]?.presence
    STDERR.puts "Aide indisponible pour « #{topic} »."
    STDERR.puts "Utilisez `bezel help` pour l'aide globale."
    exit 1
  end
  puts parser
else
  STDERR.puts "Erreur : sous-commande inconnue « #{command} »"
  STDERR.puts parser
  exit 1
end
