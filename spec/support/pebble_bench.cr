require "http/client"
require "http/server"
require "json"
require "openssl"

# Un serveur fictif, avec son état et sa configuration, face au banc Pebble
# lancé par `lib/acme/scripts/pebble.sh`. Bezel y est le vrai programme.
class PebbleBench
  PORT = ENV["ACME_PEBBLE_HTTP_PORT"]?.try(&.to_i) || 0

  getter dir : String

  # *certificates* et *solvers* sont du TOML. `DIR` y désigne le répertoire
  # du banc.
  #
  # *program* remplace la ligne de commande de Bezel, et *env* s'ajoute à son
  # environnement.
  def initialize(@dir : String, @solvers : String, @certificates : String, @account : String = "",
                 @vault : String = "", @program : Program? = nil, @env = {} of String => String)
    if ENV["PEBBLE_EAB_REQUIRED"]? == "1" && @account.empty?
      @account = %(eab = { kid_env = "BANC_EAB_KID", hmac_key_env = "BANC_EAB_HMAC" })
      @vault = %([vault]\nsource = "environment")
    end
    Dir.mkdir(File.join(@dir, "state"), 0o700)
    configure
  end

  # Réécrit la configuration.
  def configure(certificates = @certificates, directory = ENV["ACME_PEBBLE_DIRECTORY"]) : Nil
    @certificates = certificates
    File.write(File.join(@dir, "bezel.toml"), <<-TOML.gsub("DIR", @dir))
      #{@vault}

      [accounts.banc]
      directory = "#{directory}"
      accept_terms = true
      contacts = ["mailto:test@example.net"]
      ca_file = "#{ENV["ACME_PEBBLE_CA"]}"
      #{@account}

      #{@solvers}

      #{@certificates}
      TOML
  end

  def path(name : String) : String
    File.join(@dir, name)
  end

  def store : Bezel::Store
    Bezel::Store.new(path("state"))
  end

  private def arguments(args : Array(String)) : Array(String)
    args + ["-c", path("bezel.toml"), "-s", path("state")]
  end

  private ENVIRONMENT = {
    "BANC_EAB_KID"  => ENV["ACME_PEBBLE_EAB_KID"]? || "",
    "BANC_EAB_HMAC" => ENV["ACME_PEBBLE_EAB_HMAC"]? || "",
  }

  # Lance Bezel et échoue si le code de sortie n'est pas *code*.
  def run!(code : Int32, *args : String) : {String, String}
    run!(code, args.to_a)
  end

  def run!(code : Int32, args : Array(String)) : {String, String}
    status, output, errors = program.run(arguments(args), env: ENVIRONMENT.merge(@env))
    fail "bezel #{args.join(' ')} : code #{status} au lieu de #{code}\n#{output}#{errors}" unless status == code
    {output, errors}
  end

  # Lance Bezel sans attendre.
  def start(*args : String, error = Process::Redirect::Close) : Process
    Process.new(program.path, arguments(args.to_a), env: {"LC_ALL" => "fr_FR.UTF-8"}.merge(ENVIRONMENT).merge(@env),
      error: error)
  end

  private def program : Program
    @program || Program.cli
  end

  def id(name : String) : String
    store.certificate(name).should_not(be_nil).id
  end

  # Contrôle d'un certificat par `openssl` : signatures jusqu'à la racine de
  # Pebble, noms, clé.
  def verify(name : String, names : Array(String)) : Nil
    directory = File.join(store.root, "certs", Bezel::Domain.directory_name(name), "current")
    fullchain, privkey = File.join(directory, "fullchain.pem"), File.join(directory, "privkey.pem")
    openssl(["x509", "-in", fullchain, "-noout", "-pubkey"]).should eq(openssl(["pkey", "-in", privkey, "-pubout"]))
    san = openssl(["x509", "-in", fullchain, "-noout", "-ext", "subjectAltName"])
    san.scan(/DNS:([^\s,]+)/).map(&.[1]).sort!.should eq(names.sort)
    File.info(privkey).permissions.value.should eq(0o600)

    verified = (0..ENV["PEBBLE_ALTERNATE_ROOTS"].to_i).any? do |index|
      root = path("root.pem")
      File.write(root, Acme::DefaultHttpTransport.new(ca_file: ENV["ACME_PEBBLE_CA"])
        .request("GET", "#{ENV["ACME_PEBBLE_MANAGEMENT"]}/roots/#{index}", HTTP::Headers.new, "")[2])
      Process.run("openssl", ["verify", "-CAfile", root, "-untrusted", fullchain, fullchain]).success?
    end
    verified.should be_true
  end

  private def openssl(args : Array(String)) : String
    output = IO::Memory.new
    Process.run("openssl", args, output: output).success?.should be_true
    output.to_s
  end

  # Nom que les autres tests n'utilisent pas.
  def self.domain : String
    "#{Random::Secure.hex(6)}.example.net"
  end

  # Serveur web qui publie *root* sur le port où Pebble valide HTTP-01.
  def self.with_web_server(root : String, &)
    server = HTTP::Server.new([HTTP::StaticFileHandler.new(root, directory_listing: false)])
    server.bind_tcp("127.0.0.1", PORT)
    spawn { server.listen }
    Fiber.yield
    begin
      yield
    ensure
      server.close
    end
  end

  # Script DNS : ajoute ou retire UNE valeur chez pebble-challtestsrv, qui ne
  # sait que tout effacer, et note chaque appel.
  def write_dns_hook : Nil
    write_script(path("dns"), <<-SH)
      set -eu
      echo "$BEZEL_ACTION $1 $2" >> "#{dir}/dns.log"
      values="#{dir}/txt-$1"
      touch "$values"
      post() { curl -fsS -d "$2" "#{ENV["ACME_PEBBLE_CHALLTESTSRV"]}/$1" >/dev/null; }
      if [ "$BEZEL_ACTION" = present ]; then
        echo "$2" >> "$values"
        post set-txt "{\\"host\\":\\"$1.\\",\\"value\\":\\"$2\\"}"
      else
        grep -vxF -e "$2" "$values" > "$values.new" || true
        mv "$values.new" "$values"
        post clear-txt "{\\"host\\":\\"$1.\\"}"
        while read -r value; do
          post set-txt "{\\"host\\":\\"$1.\\",\\"value\\":\\"$value\\"}"
        done < "$values"
      fi
      SH
  end

  DNS_SOLVER = <<-TOML
    [solvers.script]
    type = "dns-hook"
    present_command = ["DIR/dns"]
    cleanup_command = ["DIR/dns"]
    propagation_seconds = 0
    TOML

  WEB_SOLVER = <<-TOML
    [solvers.web]
    type = "webroot"
    webroot = "DIR/www"
    TOML
end

# Banc prêt à l'emploi avec un solveur webroot et son serveur web.
def with_webroot_bench(certificates : String, **options, &)
  with_tmpdir do |dir|
    Dir.mkdir(File.join(dir, "www"))
    bench = PebbleBench.new(dir, PebbleBench::WEB_SOLVER, certificates, **options)
    PebbleBench.with_web_server(File.join(dir, "www")) { yield bench }
  end
end
