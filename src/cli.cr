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

private def abort_with(message : String, hint : Object) : NoReturn
  STDERR.puts message
  STDERR.puts hint
  exit 1
end

private def print_providers : Nil
  providers = Bezel::Provider.all
  puts Messages.t("cli.providers.none") if providers.empty?
  providers.each do |provider|
    puts Messages.t("cli.providers.entry", name: provider.name, title: provider.display_name)
    provider.credentials.each do |credential|
      status = if default = credential.default
                 Messages.t("cli.providers.default", value: default)
               elsif credential.optional
                 Messages.t("cli.providers.optional")
               else
                 Messages.t("cli.providers.required")
               end
      puts Messages.t("cli.providers.variable", variable: credential.env, status: status, help: credential.help.call)
    end
    provider.help_url.try { |url| puts Messages.t("cli.providers.help_url", url: url) }
  end
end

config_path = Bezel::Config::DEFAULT_PATH
state_dir = Bezel::Store::DEFAULT_STATE_DIR

parser = OptionParser.new do |op|
  op.banner = Messages.t("cli.usage")

  op.on("-c FILE", "--config=FILE", Messages.t("cli.option.config", path: config_path)) { |path| config_path = path }
  op.on("-s DIR", "--state-dir=DIR", Messages.t("cli.option.state_dir", path: state_dir)) { |path| state_dir = path }
  op.on("-v", "--version", Messages.t("cli.option.version")) do
    puts "bezel #{Bezel::VERSION}"
    exit 0
  end
  op.on("-h", "--help", Messages.t("cli.option.help")) do
    puts op
    exit 0
  end

  op.invalid_option { |flag| abort_with(Messages.t("cli.unknown_option", option: flag), op) }
  op.missing_option { |flag| abort_with(Messages.t("cli.missing_argument", option: flag), op) }
end

positional = [] of String
parser.unknown_args { |args| positional = args }
parser.parse(ARGV)

command = positional.shift?
if command.in?("check", "c", "providers", "p", "sample", "s") && (extra = positional.first?)
  abort_with(Messages.t("cli.unexpected_argument", argument: extra), parser)
end

begin
  case command
  when nil
    abort_with(Messages.t("cli.missing_command"), parser)
  when "help"
    case topic = positional.first?.presence
    when nil              then puts parser
    when "check", "c"     then puts Messages.t("cli.help.check")
    when "providers", "p" then puts Messages.t("cli.help.providers")
    when "sample", "s"    then puts Messages.t("cli.help.sample")
    else
      abort_with(Messages.t("cli.no_help_topic", topic: topic, known: {"check", "providers", "sample"}.join(", ")), Messages.t("cli.help_hint"))
    end
  when "check", "c"
    config = Bezel::Config.load(config_path)
    Bezel::Provider.check(config)
    puts Messages.t("cli.check.ok", path: config_path, count: config.certificates.size)
    store = Bezel::Store.new(state_dir)
    if store.exists?
      store.verify
      puts Messages.t("cli.check.store_ok", path: store.root)
    else
      puts Messages.t("cli.check.no_store", path: store.root)
    end
  when "providers", "p"
    print_providers
  when "sample", "s"
    print Bezel::Config::SAMPLE
  else
    abort_with(Messages.t("cli.unknown_command", command: command), parser)
  end
rescue ex : Bezel::Error
  STDERR.puts Messages.t("cli.error", message: ex.localized)
  exit 1
rescue ex : File::Error
  reason = Messages.t("cli.system_error", path: ex.file, reason: ex.os_error.try(&.message))
  STDERR.puts Messages.t("cli.error", message: reason)
  exit 1
end
