require "yaml"

module Bezel
  # Textes destinés à l'utilisateur, hors du code : un fichier YAML par
  # langue dans `src/bezel/locales/`, lu à la compilation et intégré au
  # binaire. Le principe est celui de `Beryl::I18n`.
  #
  # ```
  # Bezel::Messages.t("cli.unknown_command", command: "foo")
  # ```
  #
  # Règles d'écriture, vérifiées par `spec/messages_locales_spec.cr` :
  #
  # * clés à points, triées à chaque niveau du YAML ;
  # * clé écrite en toutes lettres dans l'appel (`Messages.t("…")`) ;
  # * paramètres `%{nom}`, les mêmes dans toutes les langues ;
  # * pluriels : sous-clés `one` et `other`, choisies par `count:`.
  #
  # Le français est la langue de référence : un nouveau texte s'écrit
  # d'abord dans `fr.yml`. Une langue incomplète n'est jamais proposée, pour
  # ne pas mélanger deux langues à l'affichage.
  #
  # Ajouter une langue ne demande pas de toucher au code. On dépose un
  # fichier `<langue>.yml` dans `src/bezel/locales/` avant de compiler, ou
  # dans `LOCALES_DIR` sans recompiler.
  module Messages
    # Langue de référence : toute clé y existe.
    REFERENCE = "fr"

    # Langue de repli quand celle de l'utilisateur n'est pas proposée.
    FALLBACK = "en"

    # Répertoire des langues ajoutées sans recompiler.
    LOCALES_DIR = "/usr/local/share/bezel/locales"

    # Variable d'environnement qui remplace `LOCALES_DIR`.
    LOCALES_DIR_VARIABLE = "BEZEL_LOCALES_DIR"

    # Contenu des fichiers de langue embarqués. La liste vient du
    # répertoire : un fichier ajouté est pris sans modifier cette ligne.
    SOURCES = {{
                `ls '#{__DIR__.id}/locales'`.lines.map(&.strip).select(&.ends_with?(".yml"))
                  .reduce({} of String => String) do |sources, file|
                    sources[file.gsub(/\.yml$/, "")] = read_file("#{__DIR__}/locales/#{file.id}")
                    sources
                  end
              }}

    private PLACEHOLDER   = /%\{(\w+)\}/
    private LANGUAGE      = /\A[a-z]{2,3}\z/
    private PLURAL_SUFFIX = /\.(one|other)\z/

    # Caractères de contrôle et de formatage : dans un paramètre, ils
    # permettraient de falsifier l'affichage du terminal.
    private UNPRINTABLE = /[\p{Cc}\p{Cf}]/

    @@embedded = {} of String => Hash(String, String)

    # Texte de *key* dans la langue de l'utilisateur.
    def self.t(key : String, **params) : String
      strings = {} of String => String
      params.each { |name, value| strings[name.to_s] = value.to_s }
      translate(key, strings)
    end

    # Comme `t`, pour une clé et des paramètres déjà réunis (erreur typée,
    # entrée de journal). Une clé absente partout donne `[clé]` : jamais
    # d'exception pendant l'affichage.
    def self.translate(key : String, params : Hash(String, String), lang : String = language) : String
      render(catalog(lang), key, lang, params) ||
        render(catalog(REFERENCE), key, REFERENCE, params) ||
        "[#{key}]"
    end

    # Message d'une erreur du shard `acme`, qui ne porte qu'un code et des
    # paramètres. Un code inconnu donne un message générique qui le cite.
    def self.acme_error(code : String, params = {} of String => String, lang : String = language) : String
      render(catalog(lang), "acme.#{code}", lang, params) ||
        translate("acme.unknown", {"code" => code}, lang)
    end

    # Langue des messages : celle de l'utilisateur si elle est proposée,
    # l'anglais sinon.
    def self.language(tag : String = locale, directory : String = locales_dir) : String
      lang = tag.split(/[_.@-]/, 2).first.downcase
      return FALLBACK unless LANGUAGE.matches?(lang)
      return lang if SOURCES.has_key?(lang) && complete?(catalog(lang, directory))
      external(lang, directory) ? lang : FALLBACK
    end

    # Locale des messages, comme setlocale(3) : `LC_ALL`, `LC_MESSAGES`,
    # puis `LANG`, la première définie et non vide.
    def self.locale(env = ENV) : String
      {"LC_ALL", "LC_MESSAGES", "LANG"}.each do |name|
        value = env[name]?
        return value if value && !value.empty?
      end
      ""
    end

    # Répertoire des langues supplémentaires.
    def self.locales_dir : String
      ENV[LOCALES_DIR_VARIABLE]?.presence || LOCALES_DIR
    end

    # Textes d'une langue, à plat : `"a.b" => "…"`. Une langue inconnue
    # donne un catalogue vide.
    def self.catalog(lang : String, directory : String = locales_dir) : Hash(String, String)
      if source = SOURCES[lang]?
        @@embedded[lang] ||= flatten(YAML.parse(source))
      else
        external(lang, directory) || {} of String => String
      end
    end

    # Défauts d'un catalogue par rapport à la langue de référence : clés
    # absentes, paramètres différents. Vide si la langue est complète.
    def self.gaps(entries : Hash(String, String)) : Array(String)
      catalog(REFERENCE).compact_map do |key, text|
        other = entries[key]?
        if other.nil?
          "#{key}: missing"
        elsif placeholders(other) != placeholders(text)
          "#{key}: parameters"
        end
      end
    end

    # :ditto:
    def self.complete?(entries : Hash(String, String)) : Bool
      gaps(entries).empty?
    end

    # Noms des paramètres d'un texte, triés.
    def self.placeholders(text : String) : Array(String)
      text.scan(PLACEHOLDER).map(&.[1]).uniq!.sort!
    end

    # Clé d'appel d'une entrée à plat : `x.one` donne `x`.
    def self.call_key(flat : String) : String
      flat.sub(PLURAL_SUFFIX, "")
    end

    # Aplatit un YAML de textes en clés à points.
    def self.flatten(node : YAML::Any, prefix = "", into = {} of String => String) : Hash(String, String)
      if table = node.as_h?
        table.each do |key, value|
          flatten(value, prefix.empty? ? key.as_s : "#{prefix}.#{key.as_s}", into)
        end
      elsif !node.raw.nil?
        into[prefix] = node.as_s
      end
      into
    end

    # Texte de *key* dans un catalogue, ou `nil` s'il n'y est pas.
    def self.render(entries : Hash(String, String), key : String, lang : String,
                    params : Hash(String, String)) : String?
      template = entries[key]?
      if template.nil? && (count = params["count"]?.try(&.to_i64?))
        template = entries["#{key}.#{plural_form(lang, count)}"]?
      end
      template.try { |text| interpolate(text, params) }
    end

    # `one` ou `other`. En français 0 et 1 sont au singulier ; ailleurs,
    # 1 seulement.
    def self.plural_form(lang : String, count : Int64) : String
      singular = lang == "fr" ? count.in?(-1..1) : count.in?(-1, 1)
      singular ? "one" : "other"
    end

    # Remplace les `%{nom}` connus ; un nom inconnu reste tel quel.
    def self.interpolate(template : String, params : Hash(String, String)) : String
      template.gsub(PLACEHOLDER) do |whole|
        params[$1]?.try(&.scrub.gsub(UNPRINTABLE, '\u{FFFD}')) || whole
      end
    end

    # Langue déposée dans *directory*. `nil` si elle est absente, illisible
    # ou incomplète : un fichier fautif ne doit pas arrêter Bezel.
    private def self.external(lang : String, directory : String) : Hash(String, String)?
      return unless LANGUAGE.matches?(lang)
      path = File.join(directory, "#{lang}.yml")
      return unless File.file?(path)
      entries = flatten(YAML.parse(File.read(path)))
      entries if complete?(entries)
    rescue YAML::ParseException | TypeCastError | IO::Error
      nil
    end
  end
end
