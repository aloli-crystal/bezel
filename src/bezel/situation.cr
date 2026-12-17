require "./config"
require "./store"

module Bezel
  # Où en est un certificat de la configuration : ce qui est sur le disque,
  # comparé à ce qui est demandé.
  class Situation
    enum Kind
      # Jamais émis.
      Absent
      # Domaines, compte, autorité ou type de clé modifiés depuis l'émission.
      Changed
      Expired
      # À renouveler.
      Due
      Valid

      # Vrai s'il faut demander un certificat.
      def issue? : Bool
        !valid?
      end
    end

    getter certificate : Config::Certificate
    getter current : Store::Certificate?
    getter status : Store::Status
    getter kind : Kind

    def initialize(@certificate, store : Store, @now : Time = Time.utc)
      @current = store.certificate(@certificate.name)
      @status = store.status(@certificate.name)
      @kind = evaluate
    end

    # Vrai si le certificat présent n'a pas encore été déployé avec succès.
    def undeployed? : Bool
      return false unless present = @current
      hooks = @certificate.deploy_hook || @certificate.reload
      !hooks.nil? && @status.deployed != present.id
    end

    # Dernier échec, s'il concerne bien ce qui est demandé aujourd'hui.
    def failure : Store::Failure?
      @status.failure.try do |failure|
        failure if failure.directory_url == @certificate.account.directory && same_domains?(failure.domains)
      end
    end

    # Date avant laquelle ne pas réessayer, ou `nil`. *explicit* ne retient
    # que le délai demandé par l'autorité.
    def postponed_until(explicit : Bool) : Time?
      return unless (last = failure) && (date = last.retry_at)
      date if date > @now && (last.imposed? || !explicit)
    end

    # Jours entiers restants, négatifs après l'expiration.
    def self.days_left(record : Store::CertificateRecord, now : Time = Time.utc) : Int32
      (record.not_after - now).total_days.floor.to_i
    end

    # Durée restante en dessous de laquelle renouveler. Un certificat qui vit
    # moins longtemps que `renew_days` serait sinon redemandé à chaque
    # exécution, jusqu'à la limite de débit : il l'est au dernier tiers.
    def self.threshold(certificate : Config::Certificate, record : Store::CertificateRecord) : Time::Span
      lifetime = record.not_after - record.not_before
      wanted = certificate.renew_days.days
      wanted < lifetime ? wanted : lifetime / 3
    end

    private def evaluate : Kind
      return Kind::Absent unless record = @current.try(&.record)
      left = record.not_after - @now
      if !same_domains?(record.domains) || record.account != @certificate.account.name ||
         record.directory_url != @certificate.account.directory || record.key_type != @certificate.key_type
        Kind::Changed
      elsif left <= Time::Span.zero
        Kind::Expired
      elsif left < Situation.threshold(@certificate, record)
        Kind::Due
      else
        Kind::Valid
      end
    end

    private def same_domains?(domains : Array(String)) : Bool
      domains.to_set == @certificate.domains.to_set
    end
  end
end
