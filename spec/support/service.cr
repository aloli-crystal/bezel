# Processus auxiliaire des specs du mode standalone.
#
#   service serve PORT [ADRESSE]            un service qui tient un port, et
#                                           meurt s'il est déjà pris, comme nginx
#   service late DÉLAI FICHIER               tue plus tard, depuis sa propre
#                                           session, le processus dont le
#                                           numéro est dans FICHIER
#   service solve PORT ARRÊT RELANCE MODE   une émission, dans un processus à
#                                           part que la spec peut tuer
require "../../src/bezel"
require "./solver_helper"

case ARGV[0]
when "serve"
  server = TCPServer.new(ARGV[2]? || "127.0.0.1", ARGV[1].to_i)
  while client = server.accept?
    client.close
  end
when "late"
  # L'échec, quand le processus dirige déjà son groupe, n'aurait pas d'effet.
  LibC.bezel_setsid
  sleep ARGV[1].to_f.seconds
  Process.signal(Signal::TERM, File.read(ARGV[2]).strip.to_i64)
when "solve"
  settings = Bezel::Config::Standalone.new("seul", ["127.0.0.1"], ARGV[1].to_i, [ARGV[2]], [ARGV[3]])
  solver = Bezel::Solvers::Standalone.new(settings, pause: 50.milliseconds, patience: 3.seconds)
  solver.solve([fake_challenge]) do
    puts "ready"
    STDOUT.flush
    ARGV[4] == "raise" ? raise("validation") : sleep
  end
end
