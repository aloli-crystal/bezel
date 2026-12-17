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

# Codes de sortie, décrits dans l'aide. `acme.sh` a les mêmes : Beryl accepte
# 0 et 2, et prend tout autre code pour un échec.
EXIT_DONE      = 0
EXIT_ERROR     = 1
EXIT_UNCHANGED = 2

# Sous-commandes et leur forme courte.
COMMANDS = {
  "check"     => "c",
  "issue"     => "i",
  "list"      => "l",
  "providers" => "p",
  "register"  => "rg",
  "renew"     => "r",
  "sample"    => "s",
}

# Options propres à certaines sous-commandes.
OPTIONS = {
  "issue"    => Set{"--apply", "--force", "--log", "--quiet"},
  "list"     => Set{"--json"},
  "register" => Set{"--apply", "--log", "--quiet"},
  "renew"    => Set{"--apply", "--force", "--log", "--quiet", "--random-delay"},
}

# Décalage maximal de `--random-delay`, en secondes : un jour.
MAX_RANDOM_DELAY = 86_400

private def abort_with(message : String, hint : Object) : NoReturn
  STDERR.puts message
  STDERR.puts hint
  exit EXIT_ERROR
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

# Nom complet d'une sous-commande, ou `nil`.
private def canonical(name : String) : String?
  return name if name == "help" || COMMANDS.has_key?(name)
  COMMANDS.key_for?(name)
end

private def help(command : String?) : String?
  case command
  when "check"     then Messages.t("cli.help.check")
  when "issue"     then Messages.t("cli.help.issue")
  when "list"      then Messages.t("cli.help.list")
  when "providers" then Messages.t("cli.help.providers")
  when "register"  then Messages.t("cli.help.register")
  when "renew"     then Messages.t("cli.help.renew")
  when "sample"    then Messages.t("cli.help.sample")
  end
end

# Comptes nommés, ou tous.
private def select_accounts(config : Bezel::Config, names : Array(String)) : Array(Bezel::Config::Account)
  return config.accounts.values if names.empty?
  names.uniq.map do |name|
    config.accounts[name]? ||
      raise Bezel::ConfigError.new("cli.unknown_account", name: name, known: config.accounts.keys.join(", ").presence || "-")
  end
end

# Certificats nommés par leur premier domaine, ou tous.
private def select_certificates(config : Bezel::Config, names : Array(String)) : Array(Bezel::Config::Certificate)
  return config.certificates if names.empty?
  names.map(&.downcase).uniq!.map do |name|
    config.certificate(name) ||
      raise Bezel::ConfigError.new("cli.unknown_certificate", name: name,
        known: config.certificates.join(", ", &.name).presence || "-")
  end
end

private def register(accounts : Array(Bezel::Config::Account), store : Bezel::Store, vault : Bezel::Vault,
                     journal : Bezel::Journal, apply : Bool) : Bezel::Renewal::Outcome
  accounts.max_of? do |account|
    if Bezel::Authority.registered?(account, store)
      journal.info("journal.account_unchanged", account: account.name)
      next Bezel::Renewal::Outcome::Unchanged
    end
    if apply
      store.lock(Bezel::Renewal::LOCK_WAIT) { Bezel::Authority.new(account, store, vault, journal).register }
    else
      journal.info("preview.register", account: account.name, directory: account.directory)
      journal.info("preview.terms", account: account.name) unless account.accept_terms
    end
    Bezel::Renewal::Outcome::Done
  rescue ex
    journal.error(Bezel::Renewal.wrap(ex), account.name)
    Bezel::Renewal::Outcome::Failed
  end || Bezel::Renewal::Outcome::Unchanged
end

config_path = Bezel::Config::DEFAULT_PATH
state_dir = Bezel::Store::DEFAULT_STATE_DIR
log_path = nil
random_delay = 0
apply = force = quiet = json = false

# Options données, pour refuser celles qui seraient sans effet.
used = Set(String).new

parser = OptionParser.new do |op|
  op.banner = Messages.t("cli.usage")

  op.on("-a", "--apply", Messages.t("cli.option.apply")) { used << "--apply"; apply = true }
  op.on("-c FILE", "--config=FILE", Messages.t("cli.option.config", path: config_path)) { |path| config_path = path }
  op.on("-f", "--force", Messages.t("cli.option.force")) { used << "--force"; force = true }
  op.on("-j", "--json", Messages.t("cli.option.json")) { used << "--json"; json = true }
  op.on("-l FILE", "--log=FILE", Messages.t("cli.option.log")) { |path| used << "--log"; log_path = path }
  op.on("-q", "--quiet", Messages.t("cli.option.quiet")) { used << "--quiet"; quiet = true }
  op.on("-r SECONDS", "--random-delay=SECONDS", Messages.t("cli.option.random_delay")) do |text|
    used << "--random-delay"
    seconds = text.to_i?
    unless seconds && 0 <= seconds <= MAX_RANDOM_DELAY
      abort_with(Messages.t("cli.invalid_number", option: "--random-delay", max: MAX_RANDOM_DELAY), Messages.t("cli.help_hint"))
    end
    random_delay = seconds
  end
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

given = positional.shift? || abort_with(Messages.t("cli.missing_command"), parser)
command = canonical(given) || abort_with(Messages.t("cli.unknown_command", command: given), parser)

if option = (used - OPTIONS.fetch(command, Set(String).new)).first?
  abort_with(Messages.t("cli.useless_option", option: option, command: command), Messages.t("cli.help_hint"))
end
if command.in?("check", "list", "providers", "sample") && (extra = positional.first?)
  abort_with(Messages.t("cli.unexpected_argument", argument: extra), parser)
end

begin
  case command
  when "help"
    if topic = positional.first?.presence
      text = help(canonical(topic)) || abort_with(Messages.t("cli.no_help_topic", topic: topic,
        known: COMMANDS.keys.join(", ")), Messages.t("cli.help_hint"))
      puts text
    else
      puts parser
    end
  when "check"
    config = Bezel::Config.load(config_path)
    Bezel::Provider.check(config)
    puts Messages.t("cli.check.ok", path: config_path, count: config.certificates.size)
    Bezel::Provider.check_credentials(config, Bezel::Vault.new(config.vault)).each do |name|
      puts Messages.t("cli.check.credentials_ok", provider: name)
    end
    store = Bezel::Store.new(state_dir)
    if store.exists?
      store.verify
      puts Messages.t("cli.check.store_ok", path: store.root)
    else
      puts Messages.t("cli.check.no_store", path: store.root)
    end
  when "providers"
    print_providers
  when "sample"
    print Bezel::Config::SAMPLE
  when "list"
    inventory = Bezel::Inventory.new(Bezel::Config.load(config_path), Bezel::Store.new(state_dir))
    json ? puts(inventory.to_pretty_json) : inventory.to_table(STDOUT)
    inventory.errors.each { |error| STDERR.puts Messages.t("cli.error", message: error.localized) }
    exit EXIT_ERROR unless inventory.errors.empty?
  else
    config = Bezel::Config.load(config_path)
    Bezel::Provider.check(config)
    store = Bezel::Store.new(state_dir)
    vault = Bezel::Vault.new(config.vault)
    # Une simulation n'écrit rien, pas même une ligne de journal.
    journal = Bezel::Journal.new(quiet, apply ? log_path : nil)

    if command == "register"
      outcome = register(select_accounts(config, positional), store, vault, journal, apply)
    else
      abort_with(Messages.t("cli.name_required", command: command), Messages.t("cli.help_hint")) if positional.empty? && (command == "issue" || force)
      certificates = select_certificates(config, positional)
      renewal = Bezel::Renewal.new(store, vault, journal, explicit: command == "issue", force: force)
      if apply
        # Attente sans verrou, et seulement s'il y a du travail.
        sleep Random::Secure.rand(random_delay + 1).seconds if random_delay > 0 && renewal.work?(certificates)
        outcome = renewal.run(certificates)
      else
        outcome = renewal.preview(certificates)
      end
      journal.info("journal.no_certificate", path: config_path) if certificates.empty?
    end
    journal.info("preview.hint") if !apply && outcome.done?
    exit case outcome
    in .done?      then EXIT_DONE
    in .unchanged? then EXIT_UNCHANGED
    in .failed?    then EXIT_ERROR
    end
  end
rescue ex : Bezel::Error
  STDERR.puts Messages.t("cli.error", message: ex.localized)
  exit EXIT_ERROR
rescue ex : File::Error
  reason = Messages.t("cli.system_error", path: ex.file, reason: ex.os_error.try(&.message))
  STDERR.puts Messages.t("cli.error", message: reason)
  exit EXIT_ERROR
end
