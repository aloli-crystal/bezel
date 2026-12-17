require "file_utils"
require "socket"

# Défi factice. Le jeton respecte la RFC 8555 : base64url, 128 bits ou plus.
def fake_challenge(number = 1, domain = "example.net") : Bezel::Solver::Challenge
  token = "jeton-de-defi-numero-#{number.to_s.rjust(4, '0')}"
  Bezel::Solver::Challenge.new(domain, token, "#{token}.empreinte")
end

def free_port : Int32
  server = TCPServer.new("127.0.0.1", 0)
  port = server.local_address.port
  server.close
  port
end

# Script exécutable.
def write_script(path : String, body : String) : String
  File.write(path, "#!/bin/sh\n#{body}\n")
  File.chmod(path, 0o755)
  path
end
