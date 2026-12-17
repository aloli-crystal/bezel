require "./error"

module Bezel
  # Ce que Bezel dit de son travail.
  #
  # À l'écran, un texte dans la langue de l'utilisateur : les étapes sur la
  # sortie standard, sauf en mode silencieux, et toujours les erreurs sur la
  # sortie d'erreur. Dans le fichier de journal, s'il y en a un, une ligne par
  # événement avec sa clé et ses paramètres, la même dans toutes les langues :
  #
  # ```text
  # 2026-12-17T03:12:45Z info journal.issued name="example.net" date="2027-03-17"
  # ```
  class Journal
    private MODE = 0o640

    def initialize(@quiet : Bool = false, @path : String? = nil,
                   @output : IO = STDOUT, @errors : IO = STDERR)
    end

    # Étape réussie, ou absence de travail.
    def info(key : String, **params) : Nil
      strings = {} of String => String
      params.each { |name, value| strings[name.to_s] = value.to_s }
      print(@output, Messages.translate(key, strings)) unless @quiet
      write("info", String.build do |io|
        io << key
        strings.each { |name, value| io << ' ' << name << '=' << value.inspect }
      end)
    end

    # Erreur, qui concerne le certificat ou le compte *name* s'il est donné.
    def error(error : Error, name : String? = nil) : Nil
      show(error, name)
      write("error", name ? "#{error.message} name=#{name.inspect}" : error.message.to_s)
    end

    # Ce qui mérite l'attention sans être un échec.
    def warn(warning : Error, name : String) : Nil
      text = Messages.t("cli.about", name: name, message: warning.localized)
      print(@errors, Messages.t("cli.warning", message: text))
      write("warning", "#{warning.message} name=#{name.inspect}")
    end

    private def show(error : Error, name : String?) : Nil
      text = error.localized
      text = Messages.t("cli.about", name: name, message: text) if name
      print(@errors, Messages.t("cli.error", message: text))
    end

    # Une sortie fermée (terminal quitté, tube rompu) n'interrompt pas une
    # émission ni un nettoyage.
    private def print(io : IO, text : String) : Nil
      io.puts text
      io.flush
    rescue IO::Error
    end

    # Le fichier est rouvert à chaque ligne : newsyslog(8) peut le renommer
    # sans prévenir Bezel. Un journal inutilisable est signalé une fois, et
    # n'empêche pas un renouvellement.
    private def write(level : String, text : String) : Nil
      return unless path = @path
      File.open(path, "a", MODE) { |file| file.puts "#{Time.utc.to_rfc3339} #{level} #{text}" }
    rescue ex : IO::Error
      @path = nil
      show(Error.new("journal.unwritable", path: path, reason: ex.os_error.try(&.message)), nil)
    end
  end
end
