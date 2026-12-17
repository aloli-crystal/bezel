require "./config"
require "./domain"
require "./error"
require "./resolver"
require "./solvers/dns01"

module Bezel
  # Contrôle des CNAME du mode alias DNS, avant d'écrire quoi que ce soit et de
  # s'adresser à l'autorité : sans eux, la validation échoue à coup sûr, et
  # chaque échec compte dans les limites de débit.
  module ChallengeAlias
    # CNAME suivis l'un après l'autre, au plus.
    private MAX_HOPS = 8

    # Lève `SolverError` si un CNAME manque ou mène ailleurs. Rend les noms
    # que le serveur DNS n'a pas permis de vérifier : ils ne bloquent rien,
    # l'autorité tranchera.
    def self.check(certificate : Config::Certificate, resolver : Resolver = resolver(certificate)) : Array(String)
      certificate.challenge_aliases.compact_map do |domain, target|
        name, expected = "#{Solvers::Dns01::PREFIX}.#{domain}", "#{Solvers::Dns01::PREFIX}.#{target}"
        follow(resolver, name, expected)
        nil
      rescue Resolver::Unavailable
        name
      end
    end

    private def self.resolver(certificate : Config::Certificate) : Resolver
      address = certificate.solver.resolver
      address ? Resolver.new([address]) : Resolver.system
    end

    private def self.follow(resolver : Resolver, name : String, expected : String) : Nil
      last = name
      MAX_HOPS.times do
        unless found = resolver.cname(last)
          raise SolverError.new("solver.alias_missing", name: name, target: expected) if last == name
          break
        end
        return if found == expected
        last = found
      end
      raise SolverError.new("solver.alias_elsewhere", name: name, target: expected, found: last)
    end
  end
end
