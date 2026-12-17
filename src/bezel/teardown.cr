require "c/signal"
require "./error"

module Bezel
  # Actions à exécuter quoi qu'il arrive : fin normale, exception, SIGTERM,
  # SIGINT ou SIGHUP. Un simple `ensure` ne suffit pas, car un signal arrête
  # le processus sans l'exécuter.
  #
  # Seuls SIGKILL et une panne de la machine échappent à cette garantie.
  module Teardown
    SIGNALS = {Signal::TERM, Signal::INT, Signal::HUP}

    # Une action, exécutée une seule fois. Qui la demande pendant qu'elle
    # s'exécute attend sa fin : le processus ne s'arrête pas au milieu.
    private class Guard
      def initialize(@action : ->)
        @mutex = Mutex.new
        @done = false
      end

      def run : Nil
        @mutex.synchronize do
          return if @done
          @done = true
          @action.call
        end
      end
    end

    @@guards = [] of Guard
    class_getter? interrupted = false

    # Exécute le bloc, puis *action* exactement une fois. Après un signal,
    # toutes les actions en attente sont exécutées, de la plus récente à la
    # plus ancienne, puis le processus se termine avec le code 128 + signal.
    # *action* ne doit pas lever d'exception.
    #
    # Tant qu'un bloc est en cours, ce module tient les trois signaux ; il
    # leur rend ensuite leur effet par défaut. Un SIGHUP que Bezel ignorait à son
    # lancement (`nohup`) reste ignoré.
    def self.ensure(action : ->, &)
      check
      guard = Guard.new(action)
      trap if @@guards.empty?
      @@guards << guard
      begin
        yield
      ensure
        guard.run
        # Après un signal, `trap` finit les autres gardes et termine le
        # processus avec le bon code. Le programme ne doit ni continuer (il
        # déploierait un certificat pendant l'arrêt), ni sortir avant lui.
        sleep if interrupted?
        @@guards.delete(guard)
        release if @@guards.empty?
      end
    end

    # Lève une erreur si un signal a demandé l'arrêt.
    def self.check : Nil
      raise Error.new("cli.interrupted") if interrupted?
    end

    private def self.trap : Nil
      signals.each do |signal|
        signal.trap do
          next if interrupted?
          @@interrupted = true
          begin
            @@guards.reverse.each { |guard| attempt(guard) }
          ensure
            exit 128 + signal.value
          end
        end
      end
    end

    # Un nettoyage en échec n'empêche ni les suivants, ni l'arrêt. Son action
    # a déjà signalé ses erreurs.
    private def self.attempt(guard : Guard) : Nil
      guard.run
    rescue
    end

    private def self.release : Nil
      signals.each(&.reset)
    end

    private def self.signals : Array(Signal)
      SIGNALS.reject { |signal| signal.hup? && ignored?(signal) }
    end

    private def self.ignored?(signal : Signal) : Bool
      LibC.sigaction(signal, nil, out action) == 0 &&
        action.sa_sigaction.pointer == LibC::SIG_IGN.pointer
    end
  end
end
