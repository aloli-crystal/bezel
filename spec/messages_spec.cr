require "./spec_helper"

private ENTRIES = {
  "a.plain"       => "Bonjour %{who}.",
  "a.files.one"   => "%{count} fichier",
  "a.files.other" => "%{count} fichiers",
}

private def render(key, lang = "fr", **params)
  strings = {} of String => String
  params.each { |name, value| strings[name.to_s] = value.to_s }
  Bezel::Messages.render(ENTRIES, key, lang, strings)
end

# Écrit dans *directory* une langue complète, sauf les clés de *except*.
private def write_language(directory, lang, except = [] of String, &)
  entries = Bezel::Messages.catalog("en").reject(except)
  tree = {} of String => String
  entries.each { |key, text| tree[key] = yield text }
  File.write(File.join(directory, "#{lang}.yml"), tree.to_yaml)
end

describe Bezel::Messages do
  describe ".render" do
    it "interpole les paramètres connus et laisse les autres" do
      render("a.plain", who: "Philippe").should eq("Bonjour Philippe.")
      render("a.plain").should eq("Bonjour %{who}.")
    end

    it "choisit le pluriel selon la langue" do
      render("a.files", count: 0).should eq("0 fichier")
      render("a.files", count: 1).should eq("1 fichier")
      render("a.files", count: 2).should eq("2 fichiers")
      render("a.files", "en", count: 0).should eq("0 fichiers")
    end

    it "rend nil pour une clé absente" do
      render("a.missing").should be_nil
    end

    it "neutralise les caractères de contrôle des paramètres" do
      render("a.plain", who: "x\e[2J\ny").should eq("Bonjour x\u{FFFD}[2J\u{FFFD}y.")
    end
  end

  it ".translate rend [clé] si la clé n'existe nulle part" do
    Bezel::Messages.translate("no.such.key", {} of String => String).should eq("[no.such.key]")
  end

  describe ".acme_error" do
    none = {} of String => String

    it "traduit un code connu" do
      Bezel::Messages.acme_error("rateLimited", none, "fr").should contain("limite de débit")
      Bezel::Messages.acme_error("rateLimited", none, "en").should contain("rate limit")
    end

    it "cite un code inconnu" do
      Bezel::Messages.acme_error("surprise", none, "fr").should contain("surprise")
    end
  end

  describe ".locale" do
    it "suit LC_ALL, LC_MESSAGES, puis LANG, en ignorant les valeurs vides" do
      Bezel::Messages.locale({"LC_ALL" => "a", "LC_MESSAGES" => "b", "LANG" => "c"}).should eq("a")
      Bezel::Messages.locale({"LC_ALL" => "", "LC_MESSAGES" => "b", "LANG" => "c"}).should eq("b")
      Bezel::Messages.locale({"LANG" => "c"}).should eq("c")
      Bezel::Messages.locale({} of String => String).should eq("")
    end
  end

  describe ".language" do
    it "prend la langue de l'utilisateur, l'anglais à défaut" do
      {"fr_FR.UTF-8" => "fr", "fr" => "fr", "FR-be" => "fr", "en_GB" => "en",
       "C" => "en", "C.UTF-8" => "en", "POSIX" => "en", "" => "en", "de_DE" => "en",
       "../fr" => "en"}.each do |tag, expected|
        Bezel::Messages.language(tag, "/nonexistent").should eq(expected)
      end
    end

    it "propose une langue déposée dans le répertoire, sans toucher au code" do
      with_tmpdir do |dir|
        write_language(dir, "qq") { |text| "qq #{text}" }
        Bezel::Messages.language("qq_QQ.UTF-8", dir).should eq("qq")

        _, out_text, _ = Program.cli.run(["help"], "qq_QQ.UTF-8", {"BEZEL_LOCALES_DIR" => dir})
        out_text.should contain("qq Usage: bezel")
      end
    end

    it "ne propose pas une langue incomplète, fautive ou illisible" do
      with_tmpdir do |dir|
        write_language(dir, "qq", except: ["cli.usage"], &.itself)
        write_language(dir, "qr", &.gsub("%{option}", "%{other}"))
        File.write(File.join(dir, "qs.yml"), "a: [1\n")
        File.write(File.join(dir, "qt.yml"), "- a\n- b\n")
        %w[qq qr qs qt].each { |lang| Bezel::Messages.language(lang, dir).should eq("en") }
      end
    end
  end

  it "embarque une langue ajoutée dans src/bezel/locales, sans toucher au code" do
    with_tmpdir do |dir|
      FileUtils.cp_r(File.join(Program::ROOT, "src"), File.join(dir, "src"))
      FileUtils.cp_r(File.join(Program::ROOT, "examples"), File.join(dir, "examples"))
      FileUtils.cp(File.join(Program::ROOT, "shard.yml"), dir)
      write_language(File.join(dir, "src", "bezel", "locales"), "qq") { |text| "qq #{text}" }

      _, out_text, _ = Program.new(File.join(dir, "src", "cli.cr")).run(["help"], "qq_QQ.UTF-8")
      out_text.should contain("qq Usage: bezel")
    end
  end
end
