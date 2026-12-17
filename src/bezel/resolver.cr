require "random/secure"
require "socket"

module Bezel
  # Lecture d'un CNAME auprès d'un serveur DNS récursif (RFC 1035), et rien
  # d'autre. La bibliothèque standard de Crystal ne sait lire que les adresses.
  #
  # La réponse n'est pas authentifiée : elle ne sert qu'à prévenir
  # l'administrateur, jamais à décider d'une autorisation.
  class Resolver
    # Aucun serveur n'a répondu de façon exploitable.
    class Unavailable < Exception
    end

    CONFIGURATION = "/etc/resolv.conf"
    PORT          = 53

    private CNAME    = 5_u16
    private INTERNET = 1_u16
    private NXDOMAIN =     3

    # Taille maximale d'une réponse UDP sans EDNS (RFC 1035, section 2.3.4).
    private MAX_SIZE = 512

    # Renvois de compression suivis dans un nom, au plus : une réponse forgée
    # pourrait boucler.
    private MAX_POINTERS = 16

    getter servers : Array(Socket::IPAddress)

    def initialize(@servers : Array(Socket::IPAddress), @timeout : Time::Span = 3.seconds)
    end

    # Serveurs du système.
    def self.system(path : String = CONFIGURATION) : Resolver
      servers = File.read_lines(path).compact_map do |line|
        fields = line.split
        next unless fields.size >= 2 && fields[0] == "nameserver" && Socket::IPAddress.valid?(fields[1])
        Socket::IPAddress.new(fields[1], PORT)
      end
      new(servers)
    rescue IO::Error
      new([] of Socket::IPAddress)
    end

    # Adresse IP avec un port facultatif : `192.0.2.53`, `192.0.2.53:5353`,
    # `2001:db8::53` ou `[2001:db8::53]:5353`. `nil` si elle est invalide.
    def self.parse_address(text : String) : Socket::IPAddress?
      return Socket::IPAddress.new(text, PORT) if Socket::IPAddress.valid?(text)
      return unless match = text.match(/\A(?:\[([^\]]+)\]|([^:]+)):(\d{1,5})\z/)
      address = match[1]? || match[2]
      port = match[3].to_i
      return unless Socket::IPAddress.valid?(address) && 1 <= port <= 65535
      Socket::IPAddress.new(address, port)
    end

    # Cible du CNAME de *name*, en minuscules et sans point final, ou `nil` s'il
    # n'en a pas. Lève `Unavailable` si aucun serveur ne permet de le savoir.
    def cname(name : String) : String?
      servers.each do |server|
        return ask(server, name.downcase)
      rescue Unavailable | IO::Error | IndexError | ArgumentError
        # Muet, en panne ou incompréhensible : au suivant.
      end
      raise Unavailable.new
    end

    private def ask(server : Socket::IPAddress, name : String) : String?
      id = Random::Secure.rand(UInt16)
      question = encode_question(name)
      socket = UDPSocket.new(server.family)
      begin
        socket.read_timeout = @timeout
        # Connectée, la socket n'accepte que les réponses de ce serveur.
        socket.connect(server)
        socket.send(header(id) + question)
        buffer = Bytes.new(MAX_SIZE)
        size, _ = socket.receive(buffer)
        read_answer(buffer[0, size], id, question, name)
      ensure
        socket.close
      end
    end

    # Une question, récursion demandée.
    private def header(id : UInt16) : Bytes
      Slice[(id >> 8).to_u8, (id & 0xff).to_u8, 1_u8, 0_u8, 0_u8, 1_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8]
    end

    private def encode_question(name : String) : Bytes
      io = IO::Memory.new
      name.split('.') do |label|
        raise ArgumentError.new unless 1 <= label.bytesize <= 63
        io.write_byte(label.bytesize.to_u8)
        io << label
      end
      io.write_byte(0_u8)
      io.write_bytes(CNAME, IO::ByteFormat::BigEndian)
      io.write_bytes(INTERNET, IO::ByteFormat::BigEndian)
      io.to_slice
    end

    private def read_answer(message : Bytes, id : UInt16, question : Bytes, name : String) : String?
      code = message[3] & 0x0f
      # Réponse (QR) à notre question, complète (TC), sans erreur du serveur.
      usable = message.size >= 12 + question.size && u16(message, 0) == id && message[2] & 0x82 == 0x80 &&
               code.in?(0, NXDOMAIN) && u16(message, 4) == 1 &&
               String.new(message[12, question.size]).downcase == String.new(question).downcase
      raise Unavailable.new unless usable

      position = 12 + question.size
      u16(message, 6).times do
        owner, position = read_name(message, position)
        type = u16(message, position)
        size = u16(message, position + 8)
        position += 10
        return read_name(message, position).first if type == CNAME && owner == name
        position += size
      end
      nil
    end

    # Nom écrit à *position*, et position de ce qui le suit.
    private def read_name(message : Bytes, position : Int32) : {String, Int32}
      labels = [] of String
      following = nil
      pointers = 0
      while (size = message[position].to_i) != 0
        if size >= 0xc0
          raise Unavailable.new if (pointers += 1) > MAX_POINTERS
          following ||= position + 2
          position = (u16(message, position) & 0x3fff).to_i
        else
          raise Unavailable.new if size > 63 || labels.size > 127
          labels << String.new(message[position + 1, size]).scrub.downcase
          position += size + 1
        end
      end
      {labels.join('.'), following || position + 1}
    end

    private def u16(message : Bytes, position : Int32) : UInt16
      IO::ByteFormat::BigEndian.decode(UInt16, message[position, 2])
    end
  end
end
