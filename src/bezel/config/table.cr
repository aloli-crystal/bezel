require "toml"
require "../error"

class Bezel::Config
  # Lecture typée d'une table TOML. Chaque erreur nomme l'emplacement
  # (`solvers.web.port`), jamais la valeur fautive : elle pourrait être un
  # secret écrit au mauvais endroit.
  private class Table
    # Nom de compte ou de solveur ; le premier sert de nom de répertoire.
    NAME = /\A[a-z0-9][a-z0-9-]{0,62}\z/

    # Nom de variable du coffre. Le `_` obligatoire écarte la plupart des
    # secrets collés par erreur (hexadécimal, base32, clé d'accès).
    REFERENCE = /\A(?=[^_]+_)[A-Z][A-Z0-9_]{1,63}\z/

    private SAFE_KEY = /\A[\w-]{1,64}\z/

    getter path : String

    def initialize(@values : Hash(String, TOML::Type), @path : String = "")
    end

    # Refuse toute clé absente de *known*.
    def allow(*known : String) : Nil
      @values.each_key do |key|
        next if known.includes?(key)
        raise ConfigError.new("config.unknown_key", path: at(key), known: known.join(", "))
      end
    end

    def at(key : String) : String
      name = key.matches?(SAFE_KEY) ? key : "?"
      path.empty? ? name : "#{path}.#{name}"
    end

    def key?(key : String) : Bool
      @values.has_key?(key)
    end

    def string?(key : String) : String?
      return unless key?(key)
      value = @values[key]
      return value if value.is_a?(String) && !value.empty? && !value.includes?('\0')
      raise ConfigError.new("config.not_string", path: at(key))
    end

    def string(key : String) : String
      string?(key) || missing(key)
    end

    def strings?(key : String) : Array(String)?
      return unless key?(key)
      values = @values[key].as?(Array).try(&.map(&.as?(String)))
      if values && !values.empty? && values.all? { |value| value && !value.empty? && !value.includes?('\0') }
        return values.compact
      end
      raise ConfigError.new("config.not_strings", path: at(key))
    end

    def integer(key : String, default : Int32, range : Range(Int32, Int32)) : Int32
      return default unless key?(key)
      value = @values[key]
      return value.to_i32 if value.is_a?(Int64) && range.includes?(value)
      raise ConfigError.new("config.not_integer", path: at(key), min: range.begin, max: range.end)
    end

    def boolean(key : String, default : Bool) : Bool
      return default unless key?(key)
      value = @values[key]
      return value if value.is_a?(Bool)
      raise ConfigError.new("config.not_boolean", path: at(key))
    end

    # Commande d'un hook : une liste d'arguments, programme en chemin
    # absolu. Une chaîne est refusée, car il faudrait un interpréteur.
    def command?(key : String) : Array(String)?
      return unless key?(key)
      values = @values[key].as?(Array).try(&.map(&.as?(String)))
      program = values.try(&.first?)
      if values && program && program.starts_with?('/') && values.all? { |value| value && !value.includes?('\0') }
        return values.compact
      end
      raise ConfigError.new("config.not_command", path: at(key))
    end

    def command(key : String) : Array(String)
      command?(key) || missing(key)
    end

    # Chemin absolu.
    def absolute_path?(key : String) : String?
      value = string?(key)
      return value if value.nil? || value.starts_with?('/')
      raise ConfigError.new("config.not_absolute", path: at(key))
    end

    def absolute_path(key : String) : String
      absolute_path?(key) || missing(key)
    end

    # Nom d'une variable du coffre, jamais la valeur elle-même.
    def reference(key : String) : String
      missing(key) unless key?(key)
      check_reference(key, @values[key])
    end

    def references?(key : String) : Array(String)?
      strings?(key).try(&.map { |value| check_reference(key, value) })
    end

    # Nom de domaine normalisé.
    def domain(key : String, text : String, wildcard = false) : String
      name = Domain.parse(text)
      return name if name && (wildcard || !Domain.wildcard?(name))
      raise ConfigError.new("config.invalid_domain", path: at(key), domain: text)
    end

    def table?(key : String) : Table?
      return unless key?(key)
      values = @values[key]
      return Table.new(values, at(key)) if values.is_a?(Hash)
      raise ConfigError.new("config.not_table", path: at(key))
    end

    # Table dont les clés sont des noms choisis par l'utilisateur.
    def named_tables(key : String) : Hash(String, Table)
      named = {} of String => Table
      return named unless table = table?(key)
      table.keys.each do |name|
        raise ConfigError.new("config.invalid_name", path: table.at(name)) unless name.matches?(NAME)
        named[name] = table.table?(name) || table.missing(name)
      end
      named
    end

    # Tableau de tables, numéroté à partir de 1 dans les messages.
    def tables(key : String) : Array(Table)
      return [] of Table unless key?(key)
      values = @values[key].as?(Array)
      raise ConfigError.new("config.not_tables", path: at(key)) unless values
      values.map_with_index(1) do |value, number|
        raise ConfigError.new("config.not_tables", path: at(key)) unless value.is_a?(Hash)
        Table.new(value, "#{at(key)}[#{number}]")
      end
    end

    def keys : Array(String)
      @values.keys
    end

    def missing(key : String) : NoReturn
      raise ConfigError.new("config.missing", path: at(key))
    end

    private def check_reference(key : String, value : TOML::Type) : String
      return value if value.is_a?(String) && value.matches?(REFERENCE)
      raise ConfigError.new("config.not_reference", path: at(key))
    end
  end
end
