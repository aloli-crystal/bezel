require "socket"

lib LibC
  # Début de `struct ifaddrs`, commun à FreeBSD, macOS et Linux.
  struct BezelIfaddrs
    next : BezelIfaddrs*
    name : Char*
    flags : UInt
    addr : Sockaddr*
  end

  fun bezel_getifaddrs = getifaddrs(list : BezelIfaddrs**) : Int
  fun bezel_freeifaddrs = freeifaddrs(list : BezelIfaddrs*) : Void
end

module Bezel
  # Adresses IP de cette machine, que la bibliothèque standard de Crystal ne
  # sait pas énumérer.
  module LocalAddresses
    LOOPBACK = {"127.0.0.1", "::1"}

    # Les adresses de lien IPv6 sont omises : elles demandent une interface.
    def self.all : Array(String)
      return LOOPBACK.to_a if LibC.bezel_getifaddrs(out list) != 0
      begin
        found = [] of String
        entry = list
        while entry
          read(entry.value.addr).try { |address| found << address }
          entry = entry.value.next
        end
        found.empty? ? LOOPBACK.to_a : found.uniq
      ensure
        LibC.bezel_freeifaddrs(list)
      end
    end

    private def self.read(address : LibC::Sockaddr*) : String?
      return unless address
      size = case address.value.sa_family
             when LibC::AF_INET  then sizeof(LibC::SockaddrIn)
             when LibC::AF_INET6 then sizeof(LibC::SockaddrIn6)
             else                     return
             end
      ip = Socket::IPAddress.from(address, size)
      ip.address unless ip.link_local?
    end
  end
end
