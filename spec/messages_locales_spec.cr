# Garde-fous des fichiers de langue : les textes vivent dans
# `src/bezel/locales/`, pas dans le code, et les langues livrées sont
# complètes. Repris de `spec/beryl/locales_spec.cr`.

require "./spec_helper"

private SRC = File.join(Program::ROOT, "src")

# Appels qui prennent une clé de message.
private KEY_CALL = /\b(?:Messages\.t|journal\.info|\w*Error\.new)\(/

# Même appel, avec la clé écrite en toutes lettres.
private LITERAL_KEY_CALL = /\b(?:Messages\.t|journal\.info|\w*Error\.new)\(\s*"([^"#]+)"/

# Familles de clés composées à l'exécution, jamais citées dans le code.
private DYNAMIC_KEYS = /\Aacme\./

# Chaîne qui contient au moins deux mots : un texte, pas un identifiant.
# Tout en capitales, c'est une étiquette PEM.
private SENTENCE = /(?=.*\p{Ll})\p{L}{2,}[,;:]? +\p{L}{2,}/

# Contenu des chaînes d'une ligne, sans les interpolations.
private def strings(line : String) : Array(String)
  line.gsub(/\#\{[^}]*\}/, "").scan(/"((?:[^"\\]|\\.)*)"/).map(&.[1])
end

# Lignes de code, sans les commentaires : {emplacement, texte}.
private def code_lines : Array({String, String})
  Dir.glob(File.join(SRC, "**", "*.cr")).sort!.flat_map do |file|
    File.read_lines(file).map_with_index(1) do |line, number|
      {"#{Path[file].relative_to(SRC)}:#{number}", line}
    end.reject(&.[1].lstrip.starts_with?('#'))
  end
end

private def used_keys : Set(String)
  code_lines.flat_map { |(_, line)| line.scan(LITERAL_KEY_CALL).map(&.[1]) }.to_set
end

private def unsorted(node : YAML::Any, path = "/") : Array(String)
  table = node.as_h? || return [] of String
  keys = table.keys.map(&.as_s)
  bad = keys == keys.sort ? [] of String : [path]
  table.each { |key, value| bad.concat(unsorted(value, "#{path}#{key}/")) }
  bad
end

describe "fichiers de langue" do
  reference = Bezel::Messages.catalog(Bezel::Messages::REFERENCE)

  it "le français et l'anglais sont livrés" do
    Bezel::Messages::SOURCES.keys.sort!.should eq(
      Dir.children(File.join(SRC, "bezel", "locales")).map(&.rchop(".yml")).sort!)
    Bezel::Messages::SOURCES.keys.should contain("fr")
    Bezel::Messages::SOURCES.keys.should contain("en")
  end

  Bezel::Messages::SOURCES.each do |lang, source|
    it "#{lang} : clés triées, mêmes clés et mêmes paramètres que la référence" do
      entries = Bezel::Messages.catalog(lang)
      unsorted(YAML.parse(source)).should be_empty
      Bezel::Messages.gaps(entries).should be_empty
      (entries.keys - reference.keys).should be_empty
    end
  end

  it "le contrôle voit une clé absente et un paramètre différent" do
    Bezel::Messages.gaps(reference.reject("cli.usage")).should eq(["cli.usage: missing"])
    Bezel::Messages.gaps(reference.merge({"cli.unknown_option" => "%{flag}"}))
      .should eq(["cli.unknown_option: parameters"])
  end

  it "les pluriels ont les deux formes" do
    plurals = reference.keys.select(&.matches?(/\.(one|other)\z/))
    plurals.group_by { |key| Bezel::Messages.call_key(key) }
      .reject { |_, forms| forms.size == 2 }.keys.should be_empty
  end

  it "toute clé employée dans le code existe" do
    known = reference.keys.map { |key| Bezel::Messages.call_key(key) }.to_set
    (used_keys - known).to_a.should be_empty
  end

  it "aucune clé n'est orpheline" do
    known = reference.keys.map { |key| Bezel::Messages.call_key(key) }.to_set
    (known - used_keys).reject(&.matches?(DYNAMIC_KEYS)).should be_empty
  end

  it "toute clé est écrite en toutes lettres dans l'appel" do
    code_lines.select { |(_, line)| line.scan(KEY_CALL).size != line.scan(LITERAL_KEY_CALL).size }
      .map(&.[0]).should be_empty
  end

  it "aucun texte en dur dans le code" do
    code_lines.select { |(_, line)| !line.ascii_only? || strings(line).any?(SENTENCE) }
      .map(&.[0]).should be_empty
  end
end
