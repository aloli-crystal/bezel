require "base64"
require "json"
require "uri"

module Bezel::Provider
  # Identifiant attendu par un fournisseur. `env` est le nom de la variable
  # dans le coffre.
  record Credential,
    key : Symbol,
    env : String,
    help : -> String,
    secret : Bool,
    optional : Bool,
    default : String?

  # Base d'un fournisseur DNS. Il en hérite, inclut `Dns`, et se décrit par
  # des macros :
  #
  # ```
  # class Bezel::Provider::Exemple < Bezel::Provider::Base
  #   include Dns
  #
  #   provider :exemple, "Exemple DNS"
  #   api_error ExempleApi::Error
  #   client(ExempleApi::Client) { ExempleApi::Client.new(credential(:token)) }
  #   credential :token, env: "EXEMPLE_TOKEN", secret: true,
  #     help: Messages.t("provider.exemple.token")
  #   help_url "https://console.exemple.test/api"
  #
  #   # … puis `records` et `replace_rrset!`
  # end
  # ```
  #
  # `provider` et les deux verbes de `Dns` sont obligatoires : sans eux, la
  # classe ne compile pas.
  abstract class Base
    # Longueur maximale du texte d'une erreur d'API repris dans un message.
    private DETAIL_SIZE = 300

    # Secrets déjà lus, à masquer dans les erreurs.
    @secrets = Set(String).new

    def initialize(@vault : Vault)
    end

    # Nom stable : valeur de `provider` dans la configuration.
    abstract def name : String

    # Nom affiché.
    abstract def display_name : String

    # Identifiants attendus.
    def credentials : Array(Credential)
      [] of Credential
    end

    # Page où créer les identifiants.
    def help_url : String?
      nil
    end

    # Valeur d'un identifiant déclaré par `credential`. Lève `VaultError`
    # s'il manque et n'a pas de valeur par défaut.
    def credential(key : Symbol) : String
      spec = credentials.find! { |item| item.key == key }
      value = @vault.fetch?(spec.env) || spec.default || @vault.fetch(spec.env)
      @secrets << value if spec.secret
      value
    end

    # Comme `credential`, `nil` s'il manque et n'a pas de valeur par défaut.
    def credential?(key : Symbol) : String?
      spec = credentials.find! { |item| item.key == key }
      credential(key) if spec.default || @vault.fetch?(spec.env)
    end

    # Lève `VaultError` s'il manque un identifiant obligatoire.
    def check_credentials : Nil
      credentials.each { |spec| credential(spec.key) unless spec.optional }
    end

    # Exécute un appel à l'API en traduisant ses erreurs en `ProviderError`.
    # Complété par la macro `api_error`. Le solveur y enveloppe chaque
    # verbe : un fournisseur n'a pas à le faire.
    def guard(&)
      yield
    end

    # Erreur du fournisseur. Les secrets lus y sont masqués : une API peut
    # les citer dans sa réponse. L'erreur d'origine n'est pas attachée, pour
    # la même raison.
    def failure(detail : String?) : ProviderError
      text = detail.presence || "?"
      # Le plus long d'abord : un secret peut être le début d'un autre.
      forms = @secrets.flat_map { |secret| encodings(secret) }.reject(&.empty?).uniq!.sort_by! { |form| -form.size }
      text = text.gsub(Regex.union(forms), "***") unless forms.empty?
      ProviderError.new("provider.api_error", provider: name, detail: text[0, DETAIL_SIZE])
    end

    # Formes sous lesquelles une API peut citer un secret : en clair, dans une
    # URL, en JSON ou en base64.
    private def encodings(secret : String) : Array(String)
      escaped = [URI.encode_www_form(secret), URI.encode_www_form(secret, space_to_plus: false), URI.encode_path_segment(secret)]
      [secret, secret.to_json[1..-2], Base64.strict_encode(secret), Base64.urlsafe_encode(secret),
       Base64.urlsafe_encode(secret, padding: false)] + escaped + escaped.map(&.gsub(/%[0-9A-F]{2}/, &.downcase))
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end

    def pretty_print(pp : PrettyPrint) : Nil
      pp.text(to_s)
    end

    # Nom stable (minuscules, chiffres, tirets) et nom affiché. Enregistre le
    # fournisseur.
    macro provider(name, display_name)
      {% unless name.id.stringify =~ /\A[a-z0-9][a-z0-9-]{0,62}\z/ %}
        {% name.raise "provider: /[a-z0-9-]{1,63}/" %}
      {% end %}

      def name : String
        {{ name.id.stringify }}
      end

      def display_name : String
        {{ display_name }}
      end

      ::Bezel::Provider.register({{ name.id.stringify }}) { |vault| new(vault).as(::Bezel::Provider::Base) }
    end

    # Classe d'erreur de l'API, traduite en `ProviderError`.
    macro api_error(klass)
      def guard(&)
        yield
      rescue ex : {{ klass }}
        raise failure(ex.message)
      end
    end

    # Client de l'API, construit au premier appel. `client=` en donne un
    # autre, dans les specs.
    macro client(type, &block)
      @__client : {{ type }}? = nil

      def client=(@__client : {{ type }}) : Nil
      end

      def client : {{ type }}
        @__client ||= begin
          {{ block.body }}
        end
      end
    end

    # Identifiant lu dans le coffre. `help` est évalué à l'affichage, dans la
    # langue de l'utilisateur.
    macro credential(key, env, help, secret = false, optional = false, default = nil)
      CREDENTIALS << ::Bezel::Provider::Credential.new(
        key: {{ key }},
        env: {{ env }},
        help: -> { {{ help }} },
        secret: {{ secret }},
        optional: {{ optional }},
        default: {{ default }},
      )

      def credentials : Array(::Bezel::Provider::Credential)
        CREDENTIALS
      end
    end

    # Page où créer les identifiants.
    macro help_url(url)
      def help_url : String?
        {{ url }}
      end
    end

    macro inherited
      CREDENTIALS = [] of ::Bezel::Provider::Credential
    end
  end
end
