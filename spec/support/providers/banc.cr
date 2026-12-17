# La ligne de commande, avec des fournisseurs intégrés dont l'API est
# simulée : chaque changement d'un TXT est recopié chez pebble-challtestsrv,
# le serveur DNS que Pebble interroge. Seul le transport HTTP diffère des
# vrais fournisseurs : aucune requête ne part vers OVH, Gandi ou Hetzner.
require "http/client"
require "json"
require "../apis/gandi"
require "../apis/hetzner"
require "../apis/ovh"
require "../../../src/bezel"

module Banc
  # Recopie les valeurs de *fqdn* chez pebble-challtestsrv, qui ne sait que
  # tout effacer ou ajouter une valeur.
  def self.mirror(fqdn : String, values : Array(String)) : Nil
    post("clear-txt", {host: "#{fqdn}."})
    values.each { |value| post("set-txt", {host: "#{fqdn}.", value: Bezel::DnsEntry.unquote(value)}) }
  end

  private def self.post(action : String, data) : Nil
    response = HTTP::Client.post("#{ENV["ACME_PEBBLE_CHALLTESTSRV"]}/#{action}", body: data.to_json)
    raise "pebble-challtestsrv : #{action} en échec" unless response.success?
  end
end

class Bezel::Provider::OvhBanc < Bezel::Provider::Ovh
  provider :"ovh-banc", "OVH simulé"

  def client : OvhApi::Client
    @__client ||= begin
      fake = FakeOvh.new(credential(:application_secret), credential(:consumer_key))
      fake.on_change = ->Banc.mirror(String, Array(String))
      OvhApi::Client.new(credential(:application_key), credential(:application_secret), credential(:consumer_key),
        Ovh.endpoint(credential(:endpoint)), fake)
    end
  end
end

class Bezel::Provider::GandiBanc < Bezel::Provider::Gandi
  provider :"gandi-banc", "Gandi simulé"

  def client : GandiApi::Client
    @__client ||= begin
      fake = FakeGandi.new(credential(:token))
      fake.on_change = ->Banc.mirror(String, Array(String))
      GandiApi::Client.new(token: credential(:token), transport: fake)
    end
  end
end

class Bezel::Provider::HetznerBanc < Bezel::Provider::Hetzner
  provider :"hetzner-banc", "Hetzner simulé"

  def client : HetznerApi::Cloud::Client
    @__client ||= begin
      fake = FakeHetzner.new(credential(:token))
      fake.on_change = ->Banc.mirror(String, Array(String))
      HetznerApi::Cloud::Client.new(token: credential(:token), transport: fake)
    end
  end
end

require "../../../src/cli"
