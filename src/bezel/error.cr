require "./messages"

module Bezel
  # Erreur destinée à l'utilisateur : une clé de message et ses paramètres,
  # jamais un texte. Aucun paramètre ne contient de secret.
  #
  # `message` est stable et sert au journal ; `localized` est le texte à
  # afficher.
  class Error < Exception
    getter key : String
    getter params : Hash(String, String)

    def initialize(@key : String, **params)
      @params = {} of String => String
      params.each { |name, value| @params[name.to_s] = value.to_s }
      super(String.build do |io|
        io << @key
        @params.each { |name, value| io << ' ' << name << '=' << value.inspect }
      end)
    end

    # Texte dans la langue de l'utilisateur.
    def localized : String
      Messages.translate(key, params)
    end
  end

  # Configuration absente, illisible ou invalide.
  class ConfigError < Error
  end

  # Répertoire d'état inutilisable : permissions, verrou, contenu.
  class StoreError < Error
  end

  # Programme externe absent, en échec ou trop lent.
  class CommandError < Error
  end

  # Identifiant introuvable : coffre, identité ou variable.
  class VaultError < Error
  end

  # Fournisseur DNS inconnu, ou erreur de son API.
  class ProviderError < Error
  end

  # Preuve d'un défi impossible à publier ou à retirer.
  class SolverError < Error
  end
end
