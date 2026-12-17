require "./spec_helper"

# Solveur qui note ce qu'on lui demande et échoue sur commande.
private class Recorder < Bezel::Solver
  getter calls = [] of String

  def initialize(@fail_on = [] of String)
    @report = ->(error : Bezel::Error) { @calls << "report #{error.key}"; nil }
  end

  def present(domain : String, token : String, key_authorization : String) : Nil
    call("present #{token[-1]}")
  end

  def cleanup(domain : String, token : String, key_authorization : String) : Nil
    call("cleanup #{token[-1]}")
  end

  protected def settle : Nil
    call("settle")
  end

  protected def finish : Nil
    call("finish")
  end

  private def call(name : String)
    @calls << name
    raise "s3cr3t" if @fail_on.includes?(name)
  end
end

private CHALLENGES = [fake_challenge(1), fake_challenge(2)]

describe Bezel::Solver do
  it "publie tout, attend une fois, valide, puis retire tout" do
    solver = Recorder.new
    solver.solve(CHALLENGES) { solver.calls << "validate" }.should be_empty
    solver.calls.should eq(["present 1", "present 2", "settle", "validate", "cleanup 2", "cleanup 1", "finish"])
  end

  it "nettoie ce qui a été tenté après un échec de publication" do
    solver = Recorder.new(["present 1"])
    expect_raises(Exception, "s3cr3t") { solver.solve(CHALLENGES) { solver.calls << "validate" } }
    solver.calls.should eq(["present 1", "cleanup 1", "finish"])
  end

  it "nettoie après un échec de la validation ou de l'attente" do
    solver = Recorder.new
    expect_raises(Exception, "refus") { solver.solve(CHALLENGES) { raise "refus" } }
    solver.calls.last(3).should eq(["cleanup 2", "cleanup 1", "finish"])
    solver = Recorder.new(["settle"])
    expect_raises(Exception) { solver.solve(CHALLENGES) { solver.calls << "validate" } }
    solver.calls.last(4).should eq(["settle", "cleanup 2", "cleanup 1", "finish"])
  end

  it "un échec du nettoyage n'arrête pas le reste, est signalé et rendu, sans le texte d'origine" do
    solver = Recorder.new(["cleanup 2", "finish"])
    failures = solver.solve(CHALLENGES) { }
    failures.map(&.key).should eq(["solver.cleanup_failed", "solver.cleanup_failed"])
    failures.map(&.localized).join.should_not contain("s3cr3t")
    solver.calls.should contain("cleanup 1")
    solver.calls.count("report solver.cleanup_failed").should eq(2)
  end
end
