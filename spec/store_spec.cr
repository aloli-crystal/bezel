require "./spec_helper"
require "./support/certificate"

private KEY = fake_pem("PRIVATE KEY", 0)

private class Writer
  class_getter program : Program { Program.new(File.join(__DIR__, "support", "store_writer.cr")) }

  # Lance le processus auxiliaire et attend qu'il soit prêt.
  def self.start(mode : String, dir : String) : Process
    process = Process.new(program.path, [mode, dir], output: Process::Redirect::Pipe)
    process.output.gets.should eq("ready")
    process
  end

  def self.kill(process : Process) : Nil
    process.signal(Signal::KILL)
    process.wait
  end
end

# Panne simulée juste avant la bascule vers la nouvelle génération.
private class CrashingStore < Bezel::Store
  protected def activate(directory : String, id : String) : Nil
    raise "panne"
  end
end

private def expect_store_error(key : String, &)
  error = expect_raises(Bezel::StoreError) { yield }
  error.key.should eq(key)
  error.localized.should_not contain("%{")
end

private def mode(path : String) : Int32
  File.info(path, follow_symlinks: false).permissions.value.to_i32
end

private def number_of(pem : String) : String
  pem.lines[1]
end

private def with_store(&)
  with_tmpdir { |dir| yield Bezel::Store.new(dir), dir }
end

describe Bezel::Store do
  it "ne crée rien en lecture" do
    with_store do |store, dir|
      store.account_key("le").should be_nil
      store.account("le").should be_nil
      store.certificate("example.net").should be_nil
      store.certificates.should be_empty
      store.verify
      Dir.children(dir).should be_empty
    end
  end

  it "relit ce qui a été écrit" do
    with_store do |store, dir|
      store.save_account_key("le", KEY)
      store.save_account("le", Bezel::Store::AccountRecord.new("https://a.net/dir", "https://a.net/acct/1"))
      write_pair(store, 1, ["*.example.net", "example.net"])
      write_pair(store, 2)

      other = Bezel::Store.new(dir)
      other.account_key("le").should eq(KEY)
      other.account("le").try(&.account_url).should eq("https://a.net/acct/1")
      other.certificates.map(&.name).should eq(["*.example.net", "example.net"])
      certificate = other.certificate("example.net").should_not be_nil
      certificate.record.not_after.should eq(Time.utc(2027, 3, 17))
      certificate.fullchain_path.should eq("#{store.root}/certs/example.net/current/fullchain.pem")
      File.read(certificate.privkey_path).should eq(certificate.privkey)
      number_of(certificate.fullchain).should eq("2")
      other.verify
    end
  end

  it "crée des répertoires en 0700 et des fichiers en 0600, quel que soit l'umask" do
    with_store do |store, dir|
      previous = LibC.umask(0)
      begin
        store.save_account_key("le", KEY)
        write_pair(store, 1)
      ensure
        LibC.umask(previous)
      end
      Dir.glob(File.join(dir, "**", "*"), match: File::MatchOptions::All).each do |path|
        next if File.symlink?(path)
        mode(path).should eq(File.directory?(path) ? 0o700 : 0o600)
      end
    end
  end

  it "crée un répertoire d'état absent en 0700" do
    with_tmpdir do |dir|
      state = File.join(dir, "acme")
      Bezel::Store.new(state).save_account_key("le", KEY)
      mode(state).should eq(0o700)
    end
  end

  it "ne touche pas aux données d'acme.sh et ne les lit pas" do
    with_store do |store, dir|
      legacy = {".acme.sh/account.conf", "certs/example.net_ecc/example.net.key", "certs/example.net/fullchain.cer"}
      legacy.each do |name|
        Dir.mkdir_p(File.dirname(File.join(dir, name)))
        File.write(File.join(dir, name), "acme.sh #{name}")
      end
      store.certificates.should be_empty
      write_pair(store, 1)
      store.certificates.size.should eq(1)
      legacy.each { |name| File.read(File.join(dir, name)).should eq("acme.sh #{name}") }
      Dir.children(dir).sort!.should eq([".acme.sh", "bezel", "certs"])
    end
  end

  it "garde la clé d'un compte, sauf demande explicite" do
    with_store do |store, _|
      store.save_account_key("le", KEY)
      expect_store_error("store.account_key_exists") { store.save_account_key("le", fake_pem("PRIVATE KEY", 1)) }
      store.account_key("le").should eq(KEY)
      store.save_account_key("le", fake_pem("EC PRIVATE KEY", 1), replace: true)
      store.account_key("le").should eq(fake_pem("EC PRIVATE KEY", 1))
    end
  end

  it "refuse un contenu PEM vide ou inversé" do
    with_store do |store, dir|
      certificate, key = fake_pem("CERTIFICATE", 1), fake_pem("PRIVATE KEY", 1)
      [{key, certificate}, {certificate, ""}, {"", key}, {certificate + key, key}].each do |(chain, private_key)|
        expect_store_error("store.invalid_pem") { store.save_certificate(fake_record, chain, private_key) }
      end
      Dir.children(dir).should be_empty
    end
  end

  it "refuse un nom qui sortirait de l'arborescence" do
    with_store do |store, _|
      ["../x", "", "a/b", ".."].each do |name|
        expect_store_error("store.invalid_name") { store.save_account_key(name, KEY) }
        expect_store_error("store.invalid_name") { store.certificate(name) }
        expect_store_error("store.invalid_name") { write_pair(store, 1, [name]) }
      end
      expect_store_error("store.invalid_name") { write_pair(store, 1, [] of String) }
    end
  end

  describe "remplacement d'un certificat" do
    it "ne garde que la génération active et la précédente" do
      with_store do |store, _|
        (1..4).each { |number| write_pair(store, number) }
        generations = File.join(store.root, "certs", "example.net", "generations")
        Dir.children(generations).map { |id| number_of(File.read(File.join(generations, id, "privkey.pem"))) }
          .sort!.should eq(["3", "4"])
      end
    end

    it "laisse l'ancienne paire intacte après une panne, puis efface les restes" do
      with_store do |store, dir|
        write_pair(store, 1)
        expect_raises(Exception, "panne") { write_pair(CrashingStore.new(dir), 2) }
        certificate = store.certificate("example.net").should_not be_nil
        number_of(certificate.fullchain).should eq("1")
        number_of(certificate.privkey).should eq("1")
        write_pair(store, 3)
        Dir.children(File.join(store.root, "certs", "example.net", "generations")).size.should eq(2)
      end
    end

    it "une panne à la première émission ne laisse pas de certificat" do
      with_store do |store, dir|
        expect_raises(Exception, "panne") { write_pair(CrashingStore.new(dir), 1) }
        store.certificate("example.net").should be_nil
        store.certificates.should be_empty
      end
    end

    it "garde une paire cohérente quand le processus est tué à tout moment" do
      with_store do |store, dir|
        12.times do |round|
          process = Writer.start("write", dir)
          sleep (round * 3).milliseconds
          Writer.kill(process)
          certificate = store.certificate("example.net").should_not be_nil
          certificate.fullchain.should eq(fake_pem("CERTIFICATE", number_of(certificate.fullchain).to_i))
          certificate.privkey.should eq(fake_pem("PRIVATE KEY", number_of(certificate.fullchain).to_i))
        end
        write_pair(store, 1)
        Dir.glob(File.join(dir, "**", ".tmp-*"), match: File::MatchOptions::All).should be_empty
      end
    end
  end

  describe "verrou" do
    it "refuse une seconde exécution, et se libère si le processus est tué" do
      with_store do |store, dir|
        process = Writer.start("hold", dir)
        expect_store_error("store.locked") { store.lock { } }
        expect_store_error("store.locked") { store.save_account_key("le", KEY) }
        expect_store_error("store.locked") { store.lock(wait: 150.milliseconds) { } }
        Writer.kill(process)
        store.save_account_key("le", KEY)
      end
    end

    it "attend si on le demande" do
      with_store do |store, dir|
        process = Writer.start("hold", dir)
        spawn do
          sleep 100.milliseconds
          process.signal(Signal::KILL)
        end
        store.lock(wait: 10.seconds) { true }.should be_true
        process.wait
      end
    end

    it "se prend une seule fois dans un bloc, et se libère après une erreur" do
      with_store do |store, dir|
        store.lock { store.lock { write_pair(store, 1) } }
        expect_raises(Exception, "x") { store.lock { raise "x" } }
        Bezel::Store.new(dir).lock { 42 }.should eq(42)
      end
    end

    it "n'est pas transmis aux programmes lancés sous le verrou" do
      with_store do |store, dir|
        child = store.lock { Process.new("/bin/sleep", ["5"]) }
        Bezel::Store.new(dir).lock { true }.should be_true
        child.terminate
        child.wait
      end
    end
  end

  describe "arborescence hostile ou abîmée" do
    it "refuse un lien symbolique à chaque niveau" do
      ["", "lock", "format", "accounts", "accounts/le", "accounts/le/account.key"].each do |name|
        with_store do |store, dir|
          store.save_account_key("le", KEY)
          path = name.empty? ? store.root : File.join(store.root, name)
          target = File.join(dir, "ailleurs")
          File.rename(path, target)
          File.symlink(target, path)
          before = File.file?(target) ? File.read(target) : nil
          expect_store_error("store.symlink") do
            store.save_account_key("le", fake_pem("PRIVATE KEY", 1), replace: true)
          end
          File.read(target).should eq(before) if before
        end
      end
    end

    it "refuse un lien `current` qui sort des générations" do
      with_store do |store, dir|
        write_pair(store, 1)
        current = File.join(store.root, "certs", "example.net", "current")
        generation = File.readlink(current)
        ["/etc", "../../..", "#{generation}/../..", File.join(dir, "x")].each do |target|
          File.delete(current)
          File.symlink(target, current)
          expect_store_error("store.corrupt") { store.certificate("example.net") }
          expect_store_error("store.corrupt") { write_pair(store, 2) }
        end
      end
    end

    it "refuse des droits trop larges" do
      with_store do |store, dir|
        store.save_account_key("le", KEY)
        File.chmod(File.join(store.root, "accounts", "le", "account.key"), 0o640)
        expect_store_error("store.permissions") { store.account_key("le") }
        expect_store_error("store.permissions") { store.verify }
        File.chmod(store.root, 0o770)
        expect_store_error("store.permissions") { store.account("le") }
        File.chmod(dir, 0o777)
        expect_store_error("store.permissions") { store.lock { } }
      end
    end

    it "refuse un répertoire d'état qui appartient à un autre utilisateur" do
      pending!("lancé en root") if LibC.getuid == 0
      expect_store_error("store.owner") { Bezel::Store.new("/usr").lock { } }
    end

    it "refuse un répertoire étranger ou une version inconnue" do
      with_store do |store, _|
        Dir.mkdir(store.root, 0o700)
        File.write(File.join(store.root, "notes.txt"), "x")
        expect_store_error("store.foreign") { store.lock { } }
        Dir.children(store.root).sort!.should eq(["lock", "notes.txt"])
      end
      with_store do |store, _|
        store.lock { }
        File.write(File.join(store.root, "format"), "2\n")
        expect_store_error("store.unsupported_format") { store.certificates }
        expect_store_error("store.unsupported_format") { write_pair(store, 1) }
      end
    end

    it "signale un fichier illisible sans citer son contenu" do
      with_store do |store, _|
        certificate = write_pair(store, 1)
        path = File.join(File.dirname(certificate.fullchain_path), "certificate.json")
        File.write(path, "{\"secret\": ")
        error = expect_raises(Bezel::StoreError) { store.certificates }
        error.key.should eq("store.corrupt")
        error.message.to_s.should_not contain("secret")
        File.delete(path)
        expect_store_error("store.corrupt") { store.certificate("example.net") }
      end
    end
  end
end
