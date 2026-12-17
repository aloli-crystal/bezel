require "./spec_helper"

# Codes que la bibliothèque `acme` peut lever, lus dans ses sources : un code
# ajouté là-bas doit être traduit ici.
private def library_codes : Set(String)
  code = /"([a-z]+[A-Z]\w*)"/
  Dir.glob(File.join(Program::ROOT, "lib/acme/src/**/*.cr")).flat_map do |file|
    File.read_lines(file).reject(&.lstrip.starts_with?('#')).flat_map do |line|
      # Premier argument d'une erreur, ternaire compris ; pas les paramètres.
      calls = line.scan(/(?:Error\.new|failure|super)\(([^{,]*)/).map(&.[1])
      calls << line if line.includes?("UNKNOWN_CODE =")
      calls.flat_map(&.scan(code).map(&.[1]))
    end
  end.to_set
end

# Codes annoncés par la documentation de la bibliothèque.
private def documented_codes : Set(String)
  text = File.read(File.join(Program::ROOT, "lib/acme/README.fr.adoc"))
  text.scan(/^\| `([a-z]+[A-Z]\w*)`/m).map(&.[1]).to_set
end

# Erreurs de l'autorité (RFC 8555, section 6.7).
private RFC_CODES = %w[accountDoesNotExist alreadyRevoked badCSR badNonce badPublicKey badRevocationReason
  badSignatureAlgorithm caa compound connection dns externalAccountRequired incorrectResponse invalidContact
  malformed orderNotReady rateLimited rejectedIdentifier serverInternal tls unauthorized unsupportedContact
  unsupportedIdentifier userActionRequired]

describe "erreurs de la bibliothèque acme" do
  it "les codes sont bien trouvés dans les sources" do
    library_codes.size.should be > 35
    %w[invalidKey encryptedKey connectionFailed orderFailed unknownProblem waitTimeout].each do |code|
      library_codes.should contain(code)
    end
    (documented_codes - library_codes).should be_empty
    documented_codes.size.should be > 30
  end

  Bezel::Messages::SOURCES.each_key do |lang|
    it "#{lang} : chaque code connu est traduit" do
      entries = Bezel::Messages.catalog(lang)
      (library_codes + documented_codes + RFC_CODES.to_set).reject { |code| entries.has_key?("acme.#{code}") }.should be_empty
    end
  end
end

describe Bezel::AcmeError do
  problem = Acme::Problem.from_json(<<-'JSON')
    {"type": "urn:ietf:params:acme:error:rejectedIdentifier", "detail": "refus\u001b[31m de %{domain}",
     "subproblems": [{"type": "urn:ietf:params:acme:error:caa", "detail": "CAA\nici",
                      "identifier": {"type": "dns", "value": "a.example.net"}}]}
    JSON

  it "cite l'explication de l'autorité sans caractère de contrôle" do
    error = Bezel::AcmeError.from(Acme::ProblemError.build(403, problem, "https://acme.test/", 2.hours))
    error.key.should eq("acme.rejectedIdentifier")
    error.retry_after.should eq(2.hours)
    error.localized.should contain("%{domain}")
    error.localized.should contain("a.example.net: CAA")
    {error.localized, error.message.to_s}.each(&.matches?(/\p{Cc}/).should(be_false))
  end

  it "un code inconnu a un message par défaut qui le cite" do
    unknown = Bezel::AcmeError.from(Acme::Error.new("codeDuFutur"))
    Bezel::Messages.translate("acme.unknown", {"code" => "codeDuFutur"}, "fr").should contain("codeDuFutur")
    unknown.localized.should contain("codeDuFutur")
    page = Acme::ProblemError.build(502, Acme::Problem.new, "https://acme.test/")
    Bezel::AcmeError.from(page).localized.should contain("502")
  end

  it "raccourcit un texte trop long" do
    long = Acme::Problem.new("urn:ietf:params:acme:error:malformed", "x" * 10_000)
    Bezel::AcmeError.from(Acme::ProblemError.build(400, long, "https://acme.test/")).localized.size.should be < 1000
  end
end
