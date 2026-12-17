require "./spec_helper"
require "./support/providers/memory"

private SECRET = "jetonSecretDuFournisseur"

private def with_memory(content = %([memory]\nMEMORY_TOKEN = "#{SECRET}"), &)
  with_vault(content) { |coffre| yield Bezel::Provider.build("memory", coffre.open).as(Bezel::Provider::Memory) }
end

private def compile(name : String) : {Bool, String}
  output = IO::Memory.new
  status = Process.run("crystal", ["build", "--no-codegen", "--no-color", "spec/support/providers/#{name}.cr"],
    output: output, error: output, chdir: Program::ROOT)
  {status.success?, output.to_s}
end

private class ProviderCli
  class_getter program : Program { Program.new(File.join(Program::ROOT, "spec", "support", "providers", "cli.cr")) }
end

describe Bezel::DnsEntry do
  it "met entre guillemets et compare sans en tenir compte" do
    Bezel::DnsEntry.quote("abc").should eq(%("abc"))
    Bezel::DnsEntry.quote(%("abc")).should eq(%("abc"))
    Bezel::DnsEntry.quote(%(a"b\\c)).should eq(%("a\\"b\\\\c"))
    Bezel::DnsEntry.quote("x" * 300).should eq(%("#{"x" * 255}" "#{"x" * 45}"))
    [%(a"b\\c), "x" * 300, "", "v=spf1 -all"].each do |text|
      Bezel::DnsEntry.unquote(Bezel::DnsEntry.quote(text)).should eq(text)
    end
    entry = Bezel::DnsEntry.new("", "TXT", "abc")
    entry.same_value?(%("abc")).should be_true
    entry.same_value?(%("abd")).should be_false
    Bezel::DnsEntry.new("", "A", "192.0.2.1").presentation.should eq("192.0.2.1")
  end
end

describe Bezel::Provider do
  it "trouve un fournisseur ajouté par un seul fichier" do
    Bezel::Provider.names.should contain("memory")
    provider = Bezel::Provider.all.find! { |item| item.name == "memory" }
    provider.display_name.should eq("Fournisseur en mémoire")
    provider.help_url.should eq("https://memory.example.org/")
    provider.credentials.map { |item| {item.env, item.secret, item.optional, item.default} }.should eq([
      {"MEMORY_TOKEN", true, false, nil}, {"MEMORY_ENDPOINT", false, false, "memoire"}, {"MEMORY_NOTE", false, true, nil},
    ])
  end

  it "signale un fournisseur inconnu, à la construction et dans la configuration" do
    error = expect_raises(Bezel::ProviderError) { Bezel::Provider.build("absent", Bezel::Vault.new) }
    error.key.should eq("provider.unknown")
    error.params["known"].should contain("memory")
    good = %([solvers.a]\ntype = "dns"\nprovider = "memory"\nzones = ["example.net"]\n)
    Bezel::Provider.check(Bezel::Config.parse(good))
    error = expect_raises(Bezel::ProviderError) { Bezel::Provider.check(Bezel::Config.parse(good.sub("memory", "absent"))) }
    error.params["path"].should eq("solvers.a.provider")
  end

  describe "identifiants" do
    it "lit le coffre, et prend la valeur par défaut d'une variable absente" do
      with_memory do |provider|
        provider.credential(:token).should eq(SECRET)
        provider.credential(:endpoint).should eq("memoire")
        provider.credential?(:note).should be_nil
        provider.check_credentials
        provider.client.token.should eq(SECRET)
        "#{provider.inspect} #{provider} #{provider.pretty_inspect}".should_not contain(SECRET)
      end
    end

    it "nomme la variable obligatoire qui manque" do
      with_memory("") do |provider|
        error = expect_raises(Bezel::VaultError) { provider.check_credentials }
        error.params["variable"].should eq("MEMORY_TOKEN")
      end
    end

    it "masque un secret entier quand un autre en est le début, et ses formes encodées" do
      secret = %(abc/SUITE+ "x" & é)
      ENV["PAIR_SHORT"], ENV["PAIR_LONG"] = "abc", secret
      provider = Bezel::Provider.build("pair", Bezel::Vault.new(Bezel::Config::Vault.new(environment: true)))
      provider.check_credentials
      forms = [secret, URI.encode_www_form(secret), URI.encode_www_form(secret, space_to_plus: false),
               URI.encode_www_form(secret).gsub(/%../, &.downcase), secret.to_json[1..-2],
               Base64.strict_encode(secret), Base64.urlsafe_encode(secret, padding: false)]
      forms.each { |form| provider.failure("<#{form}>").params["detail"].should eq("<***>") }
    ensure
      ENV.delete("PAIR_SHORT")
      ENV.delete("PAIR_LONG")
    end

    it "masque les secrets dans une erreur de l'API, et n'attache pas l'erreur d'origine" do
      with_memory do |provider|
        provider.client.failure = MemoryApi::Error.new("refus de #{SECRET} #{"x" * 1000}")
        error = expect_raises(Bezel::ProviderError) { provider.guard { provider.records("example.net") } }
        error.key.should eq("provider.api_error")
        error.params["detail"].should start_with("refus de ***")
        error.params["detail"].size.should eq(300)
        error.cause.should be_nil
        error.inspect_with_backtrace.should_not contain(SECRET)
      end
    end
  end

  describe Bezel::Provider::Dns do
    it "ajoute une valeur sans toucher aux autres, puis ne retire que la sienne" do
      with_memory do |provider|
        rrsets = provider.client.rrsets
        key = {"example.net", "_acme-challenge", "TXT"}
        rrsets[key] = ["sans guillemets"]
        other = {"example.net", "_acme-challenge", "A"}
        rrsets[other] = ["192.0.2.1"]
        provider.add_value!("example.net", "_acme-challenge", "TXT", %("une"))
        provider.add_value!("example.net", "_acme-challenge", "TXT", %("deux"))
        provider.add_value!("example.net", "_acme-challenge", "TXT", "deux")
        rrsets[key].should eq([%("sans guillemets"), %("une"), %("deux")])
        provider.remove_value!("example.net", "_acme-challenge", "TXT", "une")
        rrsets[key].should eq([%("sans guillemets"), %("deux")])
        provider.remove_value!("example.net", "_acme-challenge", "TXT", "absente")
        provider.remove_value!("example.net", "_acme-challenge", "TXT", "deux")
        provider.remove_value!("example.net", "_acme-challenge", "TXT", "sans guillemets")
        rrsets.has_key?(key).should be_false
        rrsets[other].should eq(["192.0.2.1"])
      end
    end
  end

  it "un fournisseur complet compile ; sans `replace_rrset!` ou sans nom, non" do
    compile("memory")[0].should be_true
    success, output = compile("incomplete")
    success.should be_false
    output.should contain("abstract `def Bezel::Provider::Dns#replace_rrset!")
    output.should contain("must be implemented by Bezel::Provider::Incomplete")
    success, output = compile("unnamed")
    success.should be_false
    output.should contain("must be implemented by Bezel::Provider::Unnamed")
  end

  describe "ligne de commande" do
    %w[providers p].each do |name|
      it "`#{name}` liste les fournisseurs et leurs identifiants, sans lire le coffre" do
        code, out_text, err_text = ProviderCli.program.run([name])
        {code, err_text}.should eq({0, ""})
        out_text.should contain("memory : Fournisseur en mémoire")
        out_text.should contain("MEMORY_TOKEN (obligatoire) : Jeton factice")
        out_text.should contain("MEMORY_ENDPOINT (défaut : memoire)")
        out_text.should contain("MEMORY_NOTE (facultatif)")
        out_text.should contain("https://memory.example.org/")
      end
    end

    it "`check` refuse un fournisseur inconnu" do
      with_tmpdir do |dir|
        path = File.join(dir, "bezel.toml")
        text = %([solvers.a]\ntype = "dns"\nprovider = "memory"\nzones = ["example.net"]\n)
        File.write(path, text)
        ProviderCli.program.run(["check", "-c", path, "-s", dir])[0].should eq(0)
        File.write(path, text.sub("memory", "absent"))
        code, _, err_text = ProviderCli.program.run(["check", "-c", path, "-s", dir])
        code.should eq(1)
        err_text.should contain("solvers.a.provider : fournisseur DNS inconnu « absent »")
        err_text.should contain("memory")
      end
    end
  end
end
