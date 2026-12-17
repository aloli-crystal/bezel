require "file_utils"

# Coffres de test. Les identités sont créées par `age-keygen` dans un
# répertoire temporaire : jamais celles de l'utilisateur, jamais son
# Trousseau.
class TestVault
  # Vrai programme `age`, ailleurs que dans les emplacements connus si besoin.
  class_getter age : String do
    Process.find_executable("age") || raise "age est nécessaire aux specs (paquet age)"
  end

  getter file : String
  getter identity : String
  property program : String

  def initialize(@dir : String, content : String)
    @program = TestVault.age
    @identity = File.join(@dir, "identity")
    @file = File.join(@dir, "credentials.toml.age")
    TestVault.keygen(@identity)
    encrypt(content)
  end

  def self.keygen(path : String) : Nil
    program = Process.find_executable("age-keygen") || raise "age-keygen est nécessaire aux specs (paquet age)"
    Process.run(program, ["-o", path]).success? || raise "age-keygen a échoué"
  end

  # Remplace le contenu du coffre, en armure comme le font Beryl et `secrets`.
  def encrypt(content : String) : Nil
    recipients = File.join(@dir, "recipients")
    Process.run(Process.find_executable("age-keygen").to_s, ["-y", "-o", recipients, @identity])
    Process.run(TestVault.age, ["--armor", "--encrypt", "-R", recipients, "-o", @file],
      input: IO::Memory.new(content)).success? || raise "age a échoué"
    File.delete(recipients)
  end

  def settings : Bezel::Config::Vault
    Bezel::Config::Vault.new(file: file, identity: identity, age: program)
  end

  def open : Bezel::Vault
    Bezel::Vault.new(settings)
  end
end

def with_vault(content : String, &)
  with_tmpdir { |dir| yield TestVault.new(dir, content), dir }
end
