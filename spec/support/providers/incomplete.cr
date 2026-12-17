# Ne doit PAS compiler : il manque `replace_rrset!`.
require "../../../src/bezel"

class Bezel::Provider::Incomplete < Bezel::Provider::Base
  include Dns

  provider :incomplete, "Incomplet"

  def records(zone : String, name : String? = nil, type : String? = nil) : Array(DnsEntry)
    [] of DnsEntry
  end
end
