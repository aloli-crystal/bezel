# Ne doit PAS compiler : la macro `provider` n'est pas appelée.
require "../../../src/bezel"

class Bezel::Provider::Unnamed < Bezel::Provider::Base
  include Dns

  def records(zone : String, name : String? = nil, type : String? = nil) : Array(DnsEntry)
    [] of DnsEntry
  end

  def replace_rrset!(zone : String, name : String, type : String, values : Array(String), ttl : Int32? = nil) : Nil
  end
end
