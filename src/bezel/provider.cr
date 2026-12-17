require "./config"
require "./dns_entry"
require "./error"
require "./vault"

module Bezel
  # Fournisseurs DNS. Un fournisseur est une classe de
  # `src/bezel/provider/`, un fichier chacun, qui s'enregistre toute seule :
  # voir `docs/ajouter-un-fournisseur.adoc`.
  module Provider
    @@factories = {} of String => Proc(Vault, Base)

    # Enregistre un fournisseur ; appelé par la macro `provider`. Un second
    # du même nom remplace le premier.
    def self.register(name : String, &factory : Vault -> Base) : Nil
      @@factories[name] = factory
    end

    # Noms connus, triés.
    def self.names : Array(String)
      @@factories.keys.sort!
    end

    # Un exemplaire de chaque fournisseur, triés par nom. Aucun n'ouvre le
    # coffre.
    def self.all : Array(Base)
      names.map { |name| build(name, Vault.new) }
    end

    # Fournisseur *name*, qui lit ses identifiants dans *vault*.
    def self.build(name : String, vault : Vault) : Base
      factory = @@factories[name]? || raise unknown("provider", name)
      factory.call(vault)
    end

    # Vérifie que les fournisseurs cités par la configuration existent.
    def self.check(config : Config) : Nil
      config.solvers.each_value do |solver|
        next unless solver.is_a?(Config::Dns)
        next if @@factories.has_key?(solver.provider)
        raise unknown("solvers.#{solver.name}.provider", solver.provider)
      end
    end

    # Vérifie, sans appeler aucune API, que le coffre contient les
    # identifiants des fournisseurs dont les certificats ont besoin. Rend les
    # noms des fournisseurs vérifiés.
    def self.check_credentials(config : Config, vault : Vault) : Array(String)
      solvers = config.certificates.compact_map(&.solver.as?(Config::Dns)).uniq!(&.name)
      names = solvers.map(&.provider).uniq!.sort!
      names.each { |name| build(name, vault).check_credentials }
      names
    end

    private def self.unknown(path : String, name : String) : ProviderError
      ProviderError.new("provider.unknown", path: path, provider: name, known: names.join(", ").presence || "-")
    end
  end
end

require "./provider/base"
require "./provider/dns"
# Un fichier ajouté dans ce répertoire est pris sans modifier cette ligne.
require "./provider/*"
