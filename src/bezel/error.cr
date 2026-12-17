require "acme"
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

    def initialize(key : String, **params)
      strings = {} of String => String
      params.each { |name, value| strings[name.to_s] = value.to_s }
      initialize(key, strings)
    end

    protected def initialize(@key : String, @params : Hash(String, String))
      super(String.build do |io|
        io << @key
        @params.each { |name, value| io << ' ' << name << '=' << value.inspect }
      end)
    end

    # Texte dans la langue de l'utilisateur.
    def localized : String
      Error.text(key, params)
    end

    # Texte d'une erreur réduite à sa clé et à ses paramètres, par exemple
    # relue sur le disque.
    def self.text(key : String, params : Hash(String, String)) : String
      key.starts_with?("acme.") ? AcmeError.text(key, params) : Messages.translate(key, params)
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

  # Déploiement d'un certificat déjà enregistré en échec.
  class DeployError < Error
  end

  # Erreur de la bibliothèque `acme`, ou de l'autorité. Son texte cite
  # l'explication de l'autorité, une donnée venue du réseau.
  class AcmeError < Error
    # Taille maximale d'une explication affichée ou conservée.
    private DETAIL_SIZE = 500

    # Sous-problèmes affichés, au plus.
    private MAX_SUBPROBLEMS = 10

    # Délai demandé par l'autorité avant un nouvel essai.
    getter retry_after : Time::Span?

    def self.from(error : Acme::Error) : self
      params = error.params.transform_values { |value| shorten(value) }
      if error.is_a?(Acme::ProblemError) && !error.subproblems.empty?
        params["subproblems"] = shorten(error.subproblems.first(MAX_SUBPROBLEMS).join(" ; ") do |problem|
          "#{problem.identifier.try(&.value) || "?"}: #{problem.detail || problem.code}"
        end.inspect_unquoted)
      end
      new(error.code, params, error.as?(Acme::ProblemError).try(&.retry_after))
    end

    protected def initialize(code : String, params : Hash(String, String), @retry_after : Time::Span?)
      super("acme.#{code}", params)
    end

    # :ditto:
    def self.text(key : String, params : Hash(String, String)) : String
      text = Messages.acme_error(key.lchop("acme."), params)
      if problem = params["problem"]?
        text = Messages.t("authority.cause", message: text, cause: Messages.acme_error(problem, params))
      end
      if key == "acme.unknownProblem" && (status = params["status"]?)
        text = Messages.t("authority.status", message: text, status: status)
      end
      if detail = params["detail"]?
        text = Messages.t("authority.detail", message: text, detail: detail)
      end
      if others = params["subproblems"]?
        text = Messages.t("authority.detail", message: text, detail: others)
      end
      if url = params["instance"]?
        text = Messages.t("authority.visit", message: text, url: url)
      end
      text
    end

    private def self.shorten(text : String) : String
      text.size > DETAIL_SIZE ? "#{text[0, DETAIL_SIZE]}..." : text
    end
  end
end
