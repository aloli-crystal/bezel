require "./error"
require "./teardown"

module Bezel
  # Un solveur sait publier puis retirer la preuve d'un défi.
  #
  # `present` et `cleanup` sont l'interface figée de `docs/contrats.adoc`.
  # Une émission passe par `solve`, qui les enchaîne et garantit le retour à
  # l'état de départ.
  abstract class Solver
    # Défi à résoudre. `domain` est l'identifiant de l'autorisation, donc
    # sans `*.`.
    record Challenge, domain : String, token : String, key_authorization : String

    # RFC 8555, section 8.1 : base64url, au moins 128 bits d'entropie.
    private TOKEN = /\A[A-Za-z0-9_-]{22,256}\z/

    # Reçoit les erreurs du nettoyage dès qu'elles surviennent, y compris
    # pendant un arrêt sur signal. Par défaut, la sortie d'erreur.
    property report : Error -> = ->(error : Error) do
      STDERR.puts Messages.t("cli.error", message: error.localized)
      STDERR.flush
    end

    # Reçoit ce qui mérite l'attention sans être un échec.
    property warn : Error -> = ->(warning : Error) do
      STDERR.puts Messages.t("cli.warning", message: warning.localized)
      STDERR.flush
    end

    # Publie la preuve d'un défi.
    abstract def present(domain : String, token : String, key_authorization : String) : Nil

    # Retire la preuve d'un défi. Accepte une preuve absente.
    abstract def cleanup(domain : String, token : String, key_authorization : String) : Nil

    # Fait les contrôles de `solve` sans rien modifier, pour les connaître avant
    # de s'adresser à l'autorité.
    def preflight : Nil
      prepare
    end

    # Publie toutes les preuves, attend qu'elles soient visibles, exécute le
    # bloc (la validation par l'autorité), puis retire les preuves. Le
    # nettoyage a lieu même après un échec, une exception ou un signal.
    #
    # Donnez tous les défis d'une commande à la fois : un service n'est alors
    # arrêté et relancé qu'une fois, et la propagation DNS attendue qu'une
    # fois.
    #
    # Rend les erreurs du nettoyage, déjà passées à `report`. Elles ne sont
    # pas levées, pour ne pas faire perdre un certificat obtenu ; l'appelant
    # doit tout de même terminer par un code d'erreur s'il y en a.
    def solve(challenges : Array(Challenge), &) : Array(Error)
      prepare
      failures = [] of Error
      attempted = [] of Challenge
      # Une étape en cours se termine avant que le nettoyage ne commence :
      # relancer un service pendant que sa commande d'arrêt tourne encore le
      # laisserait arrêté.
      step = Mutex.new
      undo = -> do
        step.synchronize do
          attempted.reverse_each do |challenge|
            collect(failures) { cleanup(challenge.domain, challenge.token, challenge.key_authorization) }
          end
          collect(failures) { finish }
        end
        nil
      end
      Teardown.ensure(undo) do
        challenges.each do |challenge|
          step.synchronize do
            Teardown.check
            attempted << challenge
            present(challenge.domain, challenge.token, challenge.key_authorization)
          end
        end
        settle unless challenges.empty?
        yield
      end
      failures
    end

    # Vérifie ce qui peut l'être avant de rien modifier. Une erreur levée ici
    # n'est suivie d'aucun nettoyage.
    protected def prepare : Nil
    end

    # Attend que les preuves publiées soient visibles de l'autorité.
    protected def settle : Nil
    end

    # Libère ce qui resterait après le retrait des preuves.
    protected def finish : Nil
    end

    protected def check_token(token : String) : Nil
      raise SolverError.new("solver.invalid_token") unless token.matches?(TOKEN)
    end

    private def collect(failures : Array(Error), &) : Nil
      yield
    rescue ex
      # Une erreur imprévue n'empêche pas la suite du nettoyage. Son texte
      # n'est pas repris : il peut contenir une donnée sensible.
      error = ex.is_a?(Error) ? ex : SolverError.new("solver.cleanup_failed", reason: ex.class)
      failures << error
      tell(report, error)
    end

    # Une sortie d'erreur fermée ne doit arrêter ni l'émission ni le nettoyage.
    protected def tell(listener : Error ->, error : Error) : Nil
      listener.call(error)
    rescue IO::Error
    end
  end
end
