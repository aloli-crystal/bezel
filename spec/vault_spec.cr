require "./spec_helper"

# Faux secrets : ils ne doivent apparaître dans aucun message.
private SECRET = "s3cr3tDuCoffre"

private CONTENT = <<-TOML
  RACINE_TOKEN = "#{SECRET}-racine"

  [ovh]
  OVH_APPLICATION_KEY = "#{SECRET}-ovh"
  OVH_ENDPOINT = "ovh-eu"

  [gandi]
  GANDI_PAT = "#{SECRET}-gandi"
  VIDE_TOKEN = ""
  NOMBRE_TOKEN = 12345
  MULTI_LIGNES = '''
  #{SECRET}
  fin'''

  [copie]
  OVH_ENDPOINT = "ovh-eu"
  OVH_APPLICATION_KEY = "#{SECRET}-autre"
  TOML

private def expect_vault_error(key : String, &) : Bezel::VaultError
  error = expect_raises(Bezel::VaultError) { yield }
  error.key.should eq(key)
  text = "#{error.message} #{error.localized} #{error.inspect_with_backtrace}"
  text.should_not contain(SECRET)
  text.should_not contain("%{")
  text.should_not match(/AGE-SECRET-KEY-(PQ-)?1/)
  error.cause.should be_nil
  error
end

describe Bezel::Vault do
  it "lit les variables des tables du coffre, à la racine ou sur plusieurs lignes" do
    with_vault(CONTENT) do |coffre|
      vault = coffre.open
      vault.fetch("GANDI_PAT").should eq("#{SECRET}-gandi")
      vault.fetch("RACINE_TOKEN").should eq("#{SECRET}-racine")
      vault.fetch("MULTI_LIGNES").should eq("#{SECRET}\nfin")
      vault.fetch_all(["OVH_ENDPOINT", "GANDI_PAT"]).should eq(
        {"OVH_ENDPOINT" => "ovh-eu", "GANDI_PAT" => "#{SECRET}-gandi"})
    end
  end

  it "signale une variable absente, vide, ambiguë ou qui n'est pas une chaîne" do
    with_vault(CONTENT) do |coffre|
      vault = coffre.open
      vault.fetch?("ABSENTE_PAT").should be_nil
      error = expect_vault_error("vault.missing_variable") { vault.fetch("ABSENTE_PAT") }
      error.params["variable"].should eq("ABSENTE_PAT")
      expect_vault_error("vault.missing_variable") { vault.fetch("VIDE_TOKEN") }
      expect_vault_error("vault.not_string") { vault.fetch("NOMBRE_TOKEN") }
      expect_vault_error("vault.ambiguous") { vault.fetch("OVH_APPLICATION_KEY") }
    end
  end

  it "ne montre aucune valeur dans `inspect`, même après lecture" do
    with_vault(CONTENT) do |coffre|
      vault = coffre.open
      vault.fetch("GANDI_PAT")
      [vault.inspect, vault.to_s, vault.pretty_inspect, [vault].inspect].each(&.should_not contain(SECRET))
    end
  end

  it "n'appelle age qu'à la première demande, une seule fois, sans lui passer de secret en argument" do
    with_vault(CONTENT) do |coffre, dir|
      log = File.join(dir, "log")
      coffre.program = write_script(File.join(dir, "age"), %(echo "$@" >> "#{log}"\nexec "#{TestVault.age}" "$@"))
      vault = coffre.open
      File.exists?(log).should be_false
      vault.fetch("GANDI_PAT")
      vault.fetch?("ABSENTE_PAT")
      calls = File.read_lines(log)
      calls.should eq(["--decrypt --identity - #{coffre.file}"].map(&.sub(coffre.file, File.realpath(coffre.file))))
      Dir.children(dir).sort!.should eq(["age", "credentials.toml.age", "identity", "log"])
    end
  end

  it "distingue un coffre absent d'une identité absente" do
    with_vault(CONTENT) do |coffre|
      File.delete(coffre.file)
      expect_vault_error("vault.file_missing") { coffre.open.fetch("GANDI_PAT") }
      File.delete(coffre.identity)
      expect_vault_error("vault.identity_missing") { coffre.open.fetch?("GANDI_PAT") }
    end
  end

  it "exige une identité lisible par son seul propriétaire" do
    with_vault(CONTENT) do |coffre|
      [0o640, 0o604, 0o620].each do |mode|
        File.chmod(coffre.identity, mode)
        expect_vault_error("vault.permissions") { coffre.open.fetch("GANDI_PAT") }
      end
      File.chmod(coffre.identity, 0o400)
      coffre.open.fetch("GANDI_PAT").should contain(SECRET)
    end
  end

  it "refuse un coffre ou un programme age que d'autres peuvent modifier" do
    with_vault(CONTENT) do |coffre, dir|
      File.chmod(coffre.file, 0o664)
      expect_vault_error("vault.permissions") { coffre.open.fetch("GANDI_PAT") }
      File.chmod(coffre.file, 0o644)
      coffre.open.fetch("GANDI_PAT").should contain(SECRET)

      coffre.program = write_script(File.join(dir, "age"), "exit 1")
      File.chmod(coffre.program, 0o775)
      expect_vault_error("vault.permissions") { coffre.open.fetch("GANDI_PAT") }
      coffre.program = File.join(dir, "absent")
      expect_vault_error("vault.age_missing") { coffre.open.fetch("GANDI_PAT") }
    end
  end

  it "refuse un répertoire où d'autres peuvent remplacer le coffre, sauf avec le bit collant" do
    with_vault(CONTENT) do |coffre, dir|
      [0o777, 0o770].each do |mode|
        File.chmod(dir, mode)
        expect_vault_error("vault.directory") { coffre.open.fetch("GANDI_PAT") }
      end
      File.chmod(dir, 0o1777)
      coffre.open.fetch("GANDI_PAT").should contain(SECRET)
    end
  end

  it "contrôle le vrai fichier, et le donne à age, quand le coffre est un lien symbolique" do
    with_vault(CONTENT) do |coffre, dir|
      real = File.join(dir, "reel")
      Dir.mkdir(real)
      target = File.join(real, "coffre")
      File.rename(coffre.file, target)
      File.symlink(target, coffre.file)
      log = File.join(dir, "log")
      coffre.program = write_script(File.join(dir, "age"), %(echo "$@" >> "#{log}"\nexec "#{TestVault.age}" "$@"))
      coffre.open.fetch("GANDI_PAT").should contain(SECRET)
      File.read(log).should contain(File.realpath(target))
      File.chmod(real, 0o777)
      expect_vault_error("vault.directory") { coffre.open.fetch("GANDI_PAT") }
    end
  end

  it "ne se bloque pas sur un tube nommé" do
    with_vault(CONTENT) do |coffre|
      File.delete(coffre.file)
      Process.run("mkfifo", [coffre.file]).success?.should be_true
      File.chmod(coffre.file, 0o600)
      expect_vault_error("vault.not_file") { coffre.open.fetch("GANDI_PAT") }
    end
  end

  it "signale un TOML dont le parseur échoue autrement que par une erreur de syntaxe" do
    with_vault(CONTENT) do |coffre|
      ["99999999999999999999", "0xffffffffffffffffffffff", "2026-13-45", "99:99:99", %("#{SECRET}\\UFFFFFFFF")].each do |value|
        coffre.encrypt("GANDI_PAT = #{value}")
        expect_vault_error("vault.invalid_toml") { coffre.open.fetch("GANDI_PAT") }
      end
    end
  end

  it "signale un coffre chiffré pour un autre, abîmé, ou dont le contenu n'est pas du TOML" do
    with_vault(CONTENT) do |coffre|
      File.delete(coffre.identity)
      TestVault.keygen(coffre.identity)
      expect_vault_error("vault.undecipherable") { coffre.open.fetch("GANDI_PAT") }
      coffre.encrypt("GANDI_PAT = #{SECRET}")
      expect_vault_error("vault.invalid_toml") { coffre.open.fetch("GANDI_PAT") }
      File.write(coffre.file, CONTENT)
      expect_vault_error("vault.undecipherable") { coffre.open.fetch("GANDI_PAT") }
      File.delete(coffre.file)
      Dir.mkdir(coffre.file)
      expect_vault_error("vault.not_file") { coffre.open.fetch("GANDI_PAT") }
    end
  end

  it "refuse une identité qui n'en est pas une, ou qui lancerait un greffon" do
    with_vault(CONTENT) do |coffre|
      valid = File.read(coffre.identity)
      ["", "# commentaire\n", SECRET, "AGE-PLUGIN-X-1QQQQ\n", "#{valid}AGE-PLUGIN-X-1QQQQ\n"].each do |text|
        File.write(coffre.identity, text)
        expect_vault_error("vault.invalid_identity") { coffre.open.fetch("GANDI_PAT") }
      end
    end
  end

  it "ne lit l'environnement que si la configuration le demande" do
    ENV["BEZEL_SPEC_TOKEN"] = SECRET
    with_vault(CONTENT) do |coffre|
      coffre.open.fetch?("BEZEL_SPEC_TOKEN").should be_nil
    end
    vault = Bezel::Vault.new(Bezel::Config::Vault.new(environment: true))
    vault.fetch("BEZEL_SPEC_TOKEN").should eq(SECRET)
    expect_vault_error("vault.missing_in_environment") { vault.fetch("ABSENTE_PAT") }
  ensure
    ENV.delete("BEZEL_SPEC_TOKEN")
  end
end
