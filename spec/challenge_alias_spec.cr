require "./spec_helper"

# Serveur DNS factice, qui donne au bloc la question reçue et envoie ce qu'il
# rend, ou rien.
private def with_dns(answer : Bytes -> Bytes?, &)
  server = UDPSocket.new
  server.bind("127.0.0.1", 0)
  spawn do
    loop do
      buffer = Bytes.new(512)
      size, client = server.receive(buffer)
      answer.call(buffer[0, size]).try { |reply| server.send(reply, client) }
    end
  rescue IO::Error
  end
  begin
    yield Bezel::Resolver.new([server.local_address], 200.milliseconds)
  ensure
    server.close
  end
end

private def encode(name : String) : Bytes
  io = IO::Memory.new
  name.split('.') { |label| io.write_byte(label.bytesize.to_u8); io << label }
  io.write_byte(0_u8)
  io.to_slice
end

# Nom de la question.
private def asked(query : Bytes) : String
  labels = [] of String
  position = 12
  while (size = query[position]) != 0
    labels << String.new(query[position + 1, size])
    position += size + 1
  end
  labels.join('.')
end

# Réponse à *query* : un CNAME vers *target*, dont le nom est un renvoi à la
# question, ou aucune donnée.
private def reply(query : Bytes, target : String?, code = 0) : Bytes
  io = IO::Memory.new
  io.write(query[0, 2])
  io.write(Bytes[0x81, 0x80 | code, 0, 1, 0, target ? 1 : 0, 0, 0, 0, 0])
  io.write(query[12..])
  if target
    data = encode(target)
    io.write(Bytes[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, data.size])
    io.write(data)
  end
  io.to_slice
end

private def zone(entries : Hash(String, String)) : Bytes -> Bytes?
  ->(query : Bytes) { reply(query, entries[asked(query)]?).as(Bytes?) }
end

private def certificate(resolver = "") : Bezel::Config::Certificate
  Bezel::Config.parse(<<-TOML).certificates.first
    [accounts.le]
    directory = "https://acme.test/directory"
    [solvers.script]
    type = "dns-hook"
    present_command = ["/bin/true"]
    cleanup_command = ["/bin/true"]
    #{resolver}
    [[certificates]]
    domains = ["example.net", "*.example.net", "example.org"]
    account = "le"
    solver = "script"
    challenge_aliases = { "example.net" = "validation.test" }
    TOML
end

describe Bezel::ChallengeAlias do
  name, target = "_acme-challenge.example.net", "_acme-challenge.validation.test"

  it "accepte un CNAME direct, ou par étapes, sans tenir compte de la casse" do
    [{name => target}, {name => target.upcase}, {name => "relais.test", "relais.test" => target}].each do |entries|
      with_dns(zone(entries)) { |resolver| Bezel::ChallengeAlias.check(certificate, resolver).should be_empty }
    end
  end

  it "refuse un CNAME absent, en donnant ce qu'il faut créer" do
    [0, 3].each do |code|
      with_dns(->(query : Bytes) { reply(query, nil, code).as(Bytes?) }) do |resolver|
        error = expect_raises(Bezel::SolverError) { Bezel::ChallengeAlias.check(certificate, resolver) }
        error.key.should eq("solver.alias_missing")
        Bezel::Messages.translate(error.key, error.params, "fr").should contain("#{name}. CNAME #{target}.")
      end
    end
  end

  it "refuse un CNAME qui mène ailleurs ou qui tourne en rond" do
    with_dns(zone({name => "autre.test"})) do |resolver|
      error = expect_raises(Bezel::SolverError) { Bezel::ChallengeAlias.check(certificate, resolver) }
      error.key.should eq("solver.alias_elsewhere")
      error.params["found"].should eq("autre.test")
    end
    with_dns(zone({name => "autre.test", "autre.test" => name})) do |resolver|
      expect_raises(Bezel::SolverError) { Bezel::ChallengeAlias.check(certificate, resolver) }
    end
  end

  it "ne bloque rien si le serveur est muet, en panne ou incompréhensible" do
    loop_reply = ->(query : Bytes) do
      message = reply(query, "a.test")
      # Le nom de la réponse renvoie à lui-même.
      position = query.size
      message[position + 1] = position.to_u8
      message.as(Bytes?)
    end
    {
      ->(_query : Bytes) { nil.as(Bytes?) },
      ->(query : Bytes) { reply(query, nil, 2).as(Bytes?) },
      ->(_query : Bytes) { Bytes[1, 2, 3].as(Bytes?) },
      ->(query : Bytes) { reply(query, "a.test")[0, query.size + 5].as(Bytes?) },
      # Réponse à une autre question.
      ->(query : Bytes) { reply(query, "a.test").tap { |message| message[0] ^= 1 }.as(Bytes?) },
      loop_reply,
    }.each do |answer|
      with_dns(answer) { |resolver| Bezel::ChallengeAlias.check(certificate, resolver).should eq([name]) }
    end
    Bezel::ChallengeAlias.check(certificate, Bezel::Resolver.new([] of Socket::IPAddress)).should eq([name])
  end

  it "lit les serveurs du système et l'adresse de la configuration" do
    with_tmpdir do |dir|
      path = File.join(dir, "resolv.conf")
      File.write(path, "# commentaire\nsearch test\nnameserver 192.0.2.1\nnameserver ::1\nnameserver nom\n")
      Bezel::Resolver.system(path).servers.map(&.to_s).should eq(["192.0.2.1:53", "[::1]:53"])
      Bezel::Resolver.system(File.join(dir, "absent")).servers.should be_empty
    end
    {"192.0.2.53" => "192.0.2.53:53", "192.0.2.53:5353" => "192.0.2.53:5353", "2001:db8::53" => "[2001:db8::53]:53",
     "[2001:db8::53]:5353" => "[2001:db8::53]:5353"}.each do |text, address|
      certificate(%(resolver = "#{text}")).solver.resolver.to_s.should eq(address)
    end
    ["dns.example.net", "192.0.2.53:0", "192.0.2.53:99999", "[::1]", "192.0.2.53:53\n"].each do |text|
      expect_raises(Bezel::ConfigError, /config.invalid_resolver/) { certificate("resolver = #{text.inspect}") }
    end
  end
end
