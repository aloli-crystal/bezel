# Processus auxiliaire de `spec/teardown_spec.cr` : `teardown MODE JOURNAL`.
require "../../src/bezel"
require "./solver_helper"

JOURNAL = ARGV[1]

def note(text : String) : Nil
  File.open(JOURNAL, "a", &.puts(text))
end

def slow(name : String) : ->
  -> do
    note "#{name} debut"
    sleep 300.milliseconds
    note "#{name} fin"
  end
end

# Solveur dont le nettoyage de la seconde preuve échoue.
class Failing < Bezel::Solver
  def present(domain : String, token : String, key_authorization : String) : Nil
  end

  def cleanup(domain : String, token : String, key_authorization : String) : Nil
    note "cleanup #{token[-1]}"
    raise "echec" if token.ends_with?('2')
  end
end

def ready : Nil
  puts "ready"
  STDOUT.flush
end

case ARGV[0]
when "wait"
  Bezel::Teardown.ensure(slow("externe")) do
    Bezel::Teardown.ensure(slow("interne")) do
      ready
      sleep
    end
  end
when "ending"
  # Le nettoyage normal est en cours quand le signal arrive.
  Bezel::Teardown.ensure(slow("externe")) do
    Bezel::Teardown.ensure(slow("interne")) { ready }
    note "suite"
  end
  note "suite"
when "short"
  Bezel::Teardown.ensure(-> { note "garde" }) do
    ready
    sleep 500.milliseconds
  end
  note "suite"
when "failing"
  Failing.new.solve([fake_challenge(1), fake_challenge(2)]) do
    ready
    sleep if ARGV[2]? == "wait"
  end
  note "suite"
end
