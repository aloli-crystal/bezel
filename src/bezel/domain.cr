module Bezel
  # Noms de domaine d'un certificat. Ils deviennent des noms de répertoire
  # et des paramètres de hook : seule la forme stricte lettres, chiffres et
  # tirets est admise (RFC 1123, section 2.1), avec un éventuel `*.` en tête.
  module Domain
    private WILDCARD = "*."
    private LABEL    = /\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z/

    # Longueur maximale d'un nom, sans le point final (RFC 1035).
    private MAX_SIZE = 253

    # Place prise par `_acme-challenge.`, que DNS-01 ajoute devant le nom.
    # Un wildcard ne se valide que par DNS-01.
    private CHALLENGE_SIZE = "_acme-challenge.".size

    # Forme normalisée (minuscules) d'un nom, ou `nil` s'il est invalide.
    # Un nom internationalisé doit être donné en punycode (`xn--…`).
    def self.parse(text : String) : String?
      name = text.downcase
      base = base(name)
      return if base.size > (wildcard?(name) ? MAX_SIZE - CHALLENGE_SIZE : MAX_SIZE)
      labels = base.split('.')
      return if labels.size < 2 || !labels.all?(LABEL)
      # Un dernier label numérique désigne une adresse IPv4.
      name unless labels.last.matches?(/\A\d+\z/)
    end

    def self.wildcard?(domain : String) : Bool
      domain.starts_with?(WILDCARD)
    end

    # Le nom sans `*.` : celui de l'autorisation ACME.
    def self.base(domain : String) : String
      domain.lchop(WILDCARD)
    end

    # Vrai si *domain* est *zone* ou un de ses sous-domaines.
    def self.within?(domain : String, zone : String) : Bool
      domain == zone || domain.ends_with?(".#{zone}")
    end

    # Nom de répertoire d'un domaine normalisé. `_` est interdit dans un nom
    # valide : `_wildcard.` n'entre donc en conflit avec aucun autre nom.
    def self.directory_name(domain : String) : String
      wildcard?(domain) ? "_wildcard.#{base(domain)}" : domain
    end
  end
end
