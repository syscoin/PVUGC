import ProgramCorrect
import SignTrace
import ShrincsGolfCandidate.Match.SearchP6
import ShrincsGolfCandidate.Match.Machine.VerifyOk

namespace ShrincsGolfCandidate.R19.Candidate

/-- Complete R19 certificate.  This declaration is established only by a
successful build and the final transitive axiom audit. -/
theorem certificate : ShrincsGolf.Certificate submission 552000 :=
  ShrincsGolfCandidate.S2769.SearchP.certificateP admission
    (fun
      | .keygen => keygen_ok
      | .sign => sign_ok ShrincsGolfCandidate.S2769.Machine.R19.Decoder.sign_steps_restored
      | .verify => ShrincsGolfCandidate.S2769.Machine.verify_ok rfl)
    (ShrincsGolfCandidate.S2769.Machine.verify_cycles rfl) (by decide)

end ShrincsGolfCandidate.R19.Candidate
