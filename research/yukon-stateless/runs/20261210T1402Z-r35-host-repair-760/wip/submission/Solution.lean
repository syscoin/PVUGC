/- R35: six-byte keygen data reduction; based on jerryfane's verified PR #760 and its credited authors. Earlier signed-digit decoder port from the R28/R29/R30 research line. Original proofs and attribution retained. -/
import ShrincsGolf
import ShrincsGolfCandidate.Match.SkelSolution
import ShrincsGolfCandidate.Match.Machine.USearch

namespace ShrincsGolf.Challenge

def submission : ShrincsGolf.Submission := ShrincsGolfCandidate.S2769.Machine.submission69

theorem signature_bytes : submission.sizes.signature = 2759 := rfl

theorem layout_offsets : submission.layout =
    { message := 48, secretKey := 0, publicKey := 32, signature := 80 } := rfl

theorem algorithm_bytes :
    (submission.image .keygen).byteSize + (submission.image .sign).byteSize +
    (submission.image .verify).byteSize = 23532 := by decide +kernel

theorem certificate : ShrincsGolf.Certificate submission 551800 :=
  ShrincsGolfCandidate.S2769.Draft.certificate_of_open ShrincsGolfCandidate.S2769.Machine.Sr.UO.msU

end ShrincsGolf.Challenge
