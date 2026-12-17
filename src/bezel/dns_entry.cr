module Bezel
  # Un enregistrement DNS, indépendant du fournisseur.
  #
  # `name` est relatif à la zone, vide pour son sommet. `type` est en
  # majuscules. `value` est telle que le fournisseur la donne : un TXT lu
  # peut avoir des guillemets ou non. `ttl` nul est le TTL par défaut.
  record DnsEntry, name : String, type : String, value : String, ttl : Int32? = nil do
    # Une chaîne d'un TXT a 255 octets au plus (RFC 1035, section 3.3.14).
    private TXT_CHUNK = /.{1,255}/m

    private QUOTED = /"((?:[^"\\]|\\.)*)"/m

    # Vrai si *other* est la même valeur, aux guillemets près.
    def same_value?(other : String) : Bool
      return value == other unless type == "TXT"
      DnsEntry.unquote(value) == DnsEntry.unquote(other)
    end

    # Valeur en présentation de fichier de zone, la forme à écrire.
    def presentation : String
      type == "TXT" ? DnsEntry.quote(value) : value
    end

    # Met un texte entre guillemets, en plusieurs chaînes s'il est long. Un
    # texte qui en a déjà est rendu tel quel.
    def self.quote(text : String) : String
      return text if text.starts_with?('"')
      slices = text.empty? ? [text] : text.scan(TXT_CHUNK).map(&.[0])
      slices.map { |slice| %("#{slice.gsub(/["\\]/) { |char| "\\#{char}" }}") }.join(' ')
    end

    # Contenu d'un texte, sans guillemets et d'un seul tenant.
    def self.unquote(text : String) : String
      stripped = text.strip
      return text unless stripped.starts_with?('"')
      stripped.scan(QUOTED).map(&.[1].gsub(/\\(.)/m, "\\1")).join
    end
  end
end
