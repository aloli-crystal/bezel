# Processus auxiliaire de `store_spec.cr`, fait pour être tué.
#
#   store_writer hold RÉPERTOIRE    prend le verrou et attend
#   store_writer write RÉPERTOIRE   remplace sans fin le même certificat
require "../../src/bezel"
require "./certificate"

store = Bezel::Store.new(ARGV[1])
case ARGV[0]
when "hold"
  store.lock do
    puts "ready"
    STDOUT.flush
    sleep
  end
when "write"
  (1..).each do |number|
    write_pair(store, number)
    puts "ready" if number == 1
    STDOUT.flush
  end
end
