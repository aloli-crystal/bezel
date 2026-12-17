# Paires factices : la clé et la chaîne portent le même numéro, ce qui
# permet de voir si elles vont ensemble.

def fake_pem(label : String, number : Int32) : String
  "-----BEGIN #{label}-----\n#{"#{number}\n" * 500}-----END #{label}-----\n"
end

def fake_record(domains = ["example.net"]) : Bezel::Store::CertificateRecord
  Bezel::Store::CertificateRecord.new(domains, "le", "https://acme.example.org/directory",
    Time.utc(2026, 12, 17), Time.utc(2027, 3, 17))
end

def write_pair(store : Bezel::Store, number : Int32, domains = ["example.net"]) : Bezel::Store::Certificate
  store.save_certificate(fake_record(domains), fake_pem("CERTIFICATE", number), fake_pem("PRIVATE KEY", number))
end
