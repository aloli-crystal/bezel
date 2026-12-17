require "json"

class Bezel::Store
  # Compte enregistré auprès d'une autorité. Sa clé est dans un fichier à
  # part. Si `directory_url` n'est plus celle de la configuration, le compte
  # est à enregistrer de nouveau.
  struct AccountRecord
    include JSON::Serializable

    # URL du répertoire ACME de l'autorité.
    getter directory_url : String
    # URL du compte, le `kid` des requêtes.
    getter account_url : String
    getter contacts : Array(String)
    getter created_at : Time

    def initialize(@directory_url, @account_url, @contacts = [] of String, @created_at = Time.utc)
    end
  end

  # Description d'un certificat émis. Le premier domaine est le principal.
  struct CertificateRecord
    include JSON::Serializable

    getter domains : Array(String)
    # Nom du compte dans la configuration.
    getter account : String
    getter directory_url : String
    getter key_type : String
    getter not_before : Time
    getter not_after : Time
    getter issued_at : Time

    def initialize(@domains, @account, @directory_url, @not_before, @not_after,
                   @key_type = "ec-256", @issued_at = Time.utc)
    end
  end

  # Dernier échec d'émission d'un certificat, effacé par un succès. `key` et
  # `params` sont ceux de l'erreur.
  struct Failure
    include JSON::Serializable

    getter at : Time
    getter key : String
    getter params : Hash(String, String)
    # Échecs consécutifs.
    getter count : Int32
    # Pas de nouvel essai automatique avant cette date.
    getter retry_at : Time?
    # Vrai si ce délai est demandé par l'autorité (Retry-After).
    getter? imposed : Bool
    # Ce qui était demandé : un autre réglage mérite un essai immédiat.
    getter domains : Array(String)
    getter directory_url : String

    def initialize(@at, @key, @params, @count, @retry_at, @imposed, @domains, @directory_url)
    end
  end

  # Suivi d'un certificat. Le déploiement est noté après coup : une panne entre
  # l'enregistrement d'un certificat et le rechargement du service laisse donc
  # `deployed` différent de la génération active, et tout est rejoué.
  struct Status
    include JSON::Serializable

    # Génération dont le déploiement a réussi.
    getter deployed : String?
    getter failure : Failure?

    def initialize(@deployed = nil, @failure = nil)
    end
  end
end
