# Processus auxiliaire des specs du mode standalone.
#
#   service serve PORT                      un service qui tient un port, et
#                                           meurt s'il est déjà pris, comme nginx
#   service solve PORT ARRÊT RELANCE MODE   une émission, dans un processus à
#                                           part que la spec peut tuer
require "../../src/bezel"
require "./solver_helper"

case ARGV[0]
when "serve"
  server = TCPServer.new("127.0.0.1", ARGV[1].to_i)
  while client = server.accept?
    client.close
  end
when "solve"
  settings = Bezel::Config::Standalone.new("seul", ["127.0.0.1"], ARGV[1].to_i, [ARGV[2]], [ARGV[3]])
  solver = Bezel::Solvers::Standalone.new(settings, pause: 50.milliseconds, patience: 3.seconds)
  solver.solve([fake_challenge]) do
    puts "ready"
    STDOUT.flush
    ARGV[4] == "raise" ? raise("validation") : sleep
  end
end
