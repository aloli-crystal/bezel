require "json"
require "./messages"
require "./renewal"
require "./situation"

module Bezel
  # Certificats de la configuration et du disque, pour `bezel list`. Ne
  # modifie rien et ne contacte personne.
  class Inventory
    # Une ligne. `state` est un identifiant stable, le même dans toutes les
    # langues : `absent`, `changed`, `expired`, `due`, `valid`, `undeployed`
    # (valide, mais déploiement à rejouer), `unmanaged` (hors configuration) ou
    # `unreadable`.
    record Entry,
      name : String,
      domains : Array(String),
      state : String,
      record : Store::CertificateRecord? = nil,
      fullchain : String? = nil,
      privkey : String? = nil,
      undeployed : Bool = false,
      failure : Store::Failure? = nil,
      error : Error? = nil

    getter entries : Array(Entry)

    def initialize(config : Config, store : Store)
      @entries = config.certificates.map { |certificate| read(certificate, store) }
      begin
        store.certificates.each do |current|
          next if config.certificate(current.name)
          @entries << Entry.new(current.name, current.record.domains, "unmanaged", current.record,
            current.fullchain_path, current.privkey_path)
        end
      rescue ex : Error
        # Déjà signalée pour un certificat de la configuration, en général.
        raise ex if @entries.none?(&.error)
      end
    end

    def errors : Array(Error)
      @entries.compact_map(&.error)
    end

    def to_table(io : IO) : Nil
      if @entries.empty?
        io.puts Messages.t("list.empty")
        return
      end
      rows = [{Messages.t("list.name"), Messages.t("list.expires"), Messages.t("list.days"),
               Messages.t("list.state"), Messages.t("list.domains")}]
      rows.concat(@entries.map { |entry| row(entry) })
      widths = (0..3).map { |column| rows.max_of(&.[column].size) }
      rows.each do |cells|
        widths.each_with_index { |width, column| io << cells[column].ljust(width) << "  " }
        io.puts cells[4]
      end
      @entries.each do |entry|
        next unless failure = entry.failure
        io.puts Messages.t("list.failure", name: entry.name, date: failure.at.to_utc.to_s("%Y-%m-%d %H:%M UTC"),
          message: Error.text(failure.key, failure.params))
      end
    end

    def to_json(json : JSON::Builder) : Nil
      json.array do
        @entries.each do |entry|
          json.object do
            json.field "name", entry.name
            json.field "domains", entry.domains
            json.field "state", entry.state
            json.field "not_after", entry.record.try(&.not_after)
            json.field "days_left", entry.record.try { |record| Situation.days_left(record) }
            json.field "issued_at", entry.record.try(&.issued_at)
            json.field "account", entry.record.try(&.account)
            json.field "directory_url", entry.record.try(&.directory_url)
            json.field "fullchain", entry.fullchain
            json.field "privkey", entry.privkey
            json.field "undeployed", entry.undeployed
            json.field "error", entry.error.try(&.key)
            json.field "last_failure" do
              if failure = entry.failure
                json.object do
                  json.field "at", failure.at
                  json.field "key", failure.key
                  json.field "params", failure.params
                  json.field "count", failure.count
                  json.field "retry_at", failure.retry_at
                end
              else
                json.null
              end
            end
          end
        end
      end
    end

    private def read(certificate : Config::Certificate, store : Store) : Entry
      situation = Situation.new(certificate, store)
      undeployed = situation.undeployed?
      state = situation.kind.to_s.underscore
      state = "undeployed" if undeployed && situation.kind.valid?
      current = situation.current
      Entry.new(certificate.name, certificate.domains, state, current.try(&.record),
        current.try(&.fullchain_path), current.try(&.privkey_path), undeployed, situation.status.failure)
    rescue ex : Error | IO::Error
      Entry.new(certificate.name, certificate.domains, "unreadable", error: Renewal.wrap(ex))
    end

    private def row(entry : Entry) : {String, String, String, String, String}
      record = entry.record
      {
        entry.name,
        record ? record.not_after.to_utc.to_s("%Y-%m-%d") : "-",
        record ? Situation.days_left(record).to_s : "-",
        state_text(entry.state),
        entry.domains.join(", "),
      }
    end

    private def state_text(state : String) : String
      case state
      when "absent"     then Messages.t("state.absent")
      when "changed"    then Messages.t("state.changed")
      when "expired"    then Messages.t("state.expired")
      when "due"        then Messages.t("state.due")
      when "valid"      then Messages.t("state.valid")
      when "undeployed" then Messages.t("state.undeployed")
      when "unmanaged"  then Messages.t("state.unmanaged")
      else                   Messages.t("state.unreadable")
      end
    end
  end
end
