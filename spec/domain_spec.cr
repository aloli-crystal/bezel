require "./spec_helper"

describe Bezel::Domain do
  it "normalise en minuscules" do
    Bezel::Domain.parse("WWW.Example.NET").should eq("www.example.net")
    Bezel::Domain.parse("*.example.net").should eq("*.example.net")
    Bezel::Domain.parse("xn--bcher-kva.example").should eq("xn--bcher-kva.example")
  end

  it "refuse ce qui n'est pas un nom complet et strict" do
    ["", ".", "..", "localhost", "example.net.", ".example.net", "a..b", "../../etc/passwd",
     "a/b.net", "-a.net", "a-.net", "a_b.net", "été.net", "a.net\n", "a.net\0", "a b.net",
     "*", "*.net", "a.*.net", "*.*.example.net", "192.0.2.1", "$(id).net", "a;b.net",
     "#{"a" * 64}.net", "#{"a." * 126}net"].each do |text|
      Bezel::Domain.parse(text).should be_nil
    end
  end

  it "accepte les longueurs limites, et garde un nom de répertoire valide" do
    long = "#{"#{"a" * 49}." * 5}net"
    long.size.should eq(253)
    Bezel::Domain.parse(long).should eq(long)
    Bezel::Domain.parse("*.#{long}").should be_nil
    wildcard = "*.#{long[17..]}"
    Bezel::Domain.parse(wildcard).should eq(wildcard)
    Bezel::Domain.directory_name(wildcard).size.should be <= 255
  end

  it "donne un nom de répertoire sans étoile" do
    Bezel::Domain.directory_name("example.net").should eq("example.net")
    Bezel::Domain.directory_name("*.example.net").should eq("_wildcard.example.net")
  end

  it "ne confond pas une zone et un nom qui finit pareil" do
    Bezel::Domain.within?("a.example.net", "example.net").should be_true
    Bezel::Domain.within?("example.net", "example.net").should be_true
    Bezel::Domain.within?("badexample.net", "example.net").should be_false
  end
end
