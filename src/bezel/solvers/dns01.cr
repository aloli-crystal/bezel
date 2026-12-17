require "base64"
require "digest/sha256"
require "../domain"
require "../solver"

module Bezel::Solvers
  # Partie commune des solveurs DNS-01 (RFC 8555, section 8.4) : nom et
  # valeur du TXT, attente de propagation.
  #
  # Un domaine et son wildcard ont le même nom d'enregistrement et deux
  # valeurs différentes. `cleanup` retire une valeur, jamais le rrset.
  abstract class Dns01 < Solver
    PREFIX = "_acme-challenge"

    # *aliases* associe un domaine à celui que vise son CNAME
    # `_acme-challenge` (voir `Config::Certificate#challenge_aliases`).
    def initialize(@propagation : Time::Span, @aliases : Hash(String, String))
    end

    # Valeur du TXT : condensé SHA-256 de la key authorization, en base64url
    # sans `=`. Seul endroit où elle est calculée ; le lot L10 la remplace
    # par `Acme::Challenge.dns01_value`.
    def self.txt_value(key_authorization : String) : String
      Base64.urlsafe_encode(Digest::SHA256.digest(key_authorization), padding: false)
    end

    # Domaine sous lequel écrire la preuve de *domain* : son alias ou
    # lui-même.
    protected def target(domain : String) : String
      name = Domain.parse(domain)
      raise SolverError.new("solver.invalid_domain", domain: domain) if name.nil? || Domain.wildcard?(name)
      @aliases[name]? || name
    end

    # Attente unique, après toutes les écritures.
    protected def settle : Nil
      sleep @propagation
    end
  end
end
