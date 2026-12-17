module Bezel::Provider
  # Capacité DNS d'un fournisseur. L'unité de travail est le rrset : toutes
  # les valeurs d'un couple (nom, type). Interface figée dans
  # `docs/contrats.adoc`.
  module Dns
    # Enregistrements d'une zone, filtrés par nom et par type s'ils sont
    # donnés.
    abstract def records(zone : String, name : String? = nil, type : String? = nil) : Array(DnsEntry)

    # Remplace toutes les valeurs d'un rrset. Une liste vide le supprime.
    abstract def replace_rrset!(zone : String, name : String, type : String,
                                values : Array(String), ttl : Int32? = nil) : Nil

    # Publie la zone, chez les fournisseurs qui le demandent.
    def refresh_zone!(zone : String) : Nil
    end

    # Ajoute une valeur sans toucher aux autres. Sans effet si elle y est.
    #
    # Cette version lit puis remplace : elle n'est pas atomique. Un
    # fournisseur dont l'API sait ajouter une valeur la redéfinit.
    def add_value!(zone : String, name : String, type : String, value : String) : Nil
      entries = rrset(zone, name, type)
      return if entries.any?(&.same_value?(value))
      values = entries.map(&.presentation) << DnsEntry.new(name, type, value).presentation
      replace_rrset!(zone, name, type, values, entries.first?.try(&.ttl))
    end

    # Retire une valeur sans toucher aux autres. Sans effet si elle n'y est
    # pas. Même réserve que `add_value!`.
    def remove_value!(zone : String, name : String, type : String, value : String) : Nil
      entries = rrset(zone, name, type)
      others = entries.reject(&.same_value?(value))
      return if others.size == entries.size
      replace_rrset!(zone, name, type, others.map(&.presentation), others.first?.try(&.ttl))
    end

    # Le filtre est refait ici : une valeur étrangère lue par erreur serait
    # recopiée dans le rrset.
    private def rrset(zone : String, name : String, type : String) : Array(DnsEntry)
      records(zone, name, type).select do |entry|
        entry.type == type && entry.name.compare(name, case_insensitive: true).zero?
      end
    end
  end
end
