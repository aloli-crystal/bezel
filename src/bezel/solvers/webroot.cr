require "../config"
require "../solver"
require "./webroot/directory"

module Bezel::Solvers
  # HTTP-01 (RFC 8555, section 8.3) par un serveur web déjà en place : la
  # preuve est un fichier de `<racine>/.well-known/acme-challenge/`.
  #
  # Le serveur web tourne sous un autre utilisateur : le fichier est en 0644
  # et les répertoires créés en 0755, quel que soit le umask. La preuve n'est
  # pas un secret.
  #
  # La racine peut être modifiable par d'autres que Bezel. Chaque niveau est
  # donc ouvert sans suivre de lien symbolique, et toute opération se fait
  # par rapport au répertoire ouvert, jamais par un chemin relu. Seule la
  # racine, choisie par l'administrateur, peut être un lien.
  class Webroot < Solver
    DIRECTORIES = {".well-known", "acme-challenge"}

    # Preuves déposées : jeton, puis identité du fichier créé.
    @created = {} of String => File::Info

    def initialize(@settings : Config::Webroot)
    end

    def present(domain : String, token : String, key_authorization : String) : Nil
      check_token(token)
      open_directory(create: true) do |directory|
        @created[token] = directory.write(token, key_authorization)
      end
    end

    # Ne retire que le fichier créé par `present`, pas un autre qui aurait
    # pris sa place. Les répertoires restent : le serveur web peut en
    # dépendre, et un autre client peut s'en servir.
    def cleanup(domain : String, token : String, key_authorization : String) : Nil
      return unless created = @created[token]?
      open_directory(create: false, &.delete(token, created))
      @created.delete(token)
    end

    private def open_directory(create : Bool, &) : Nil
      directory = Directory.open(@settings.webroot)
      begin
        DIRECTORIES.each do |name|
          child = directory.child(name, create: create) || return
          directory.close
          directory = child
        end
        yield directory
      ensure
        directory.close
      end
    end
  end
end
