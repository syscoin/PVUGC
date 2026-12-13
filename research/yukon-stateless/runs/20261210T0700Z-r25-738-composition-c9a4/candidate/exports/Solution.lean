import ShrincsGolf
import ShrincsGolfCandidate.Match.SkelSolution
import ShrincsGolfCandidate.Match.Machine.USearch

/- This entry builds on prasincs' 722b1b0a (on bal7hazar's e204f005, ty-perbole's 4e516b17 and suredesigntshirts' 36e957eb)
   and adds ercw's byte-decoder start-up (from f48b4e98) to its verifier and its signer, with stepsii's byte decoder
   (8c186dd4), and PRabahy's move of the signer's hs_again into the unreached gap (from 8281c265). -/

/- This composition additionally uses jerryfane's accepted whole-stream keygen
   from fd546e0c-8d00-48e9-bfc3-8cc4bdf0f704 (PR #738, exact 8ff2aff450a5394148651e617c124ec061a68ff8).
   Its five keygen image/proof modules are retained exactly. The signer and verifier
   retain the R25 two-byte prefix-dictionary saving, developed from ercw's #729 proof. -/

namespace ShrincsGolf.Challenge

def submission : ShrincsGolf.Submission := ShrincsGolfCandidate.S2769.Machine.submission69

theorem signature_bytes : submission.sizes.signature = 2760 := rfl

theorem layout_offsets : submission.layout =
    { message := 48, secretKey := 0, publicKey := 32, signature := 80 } := rfl

theorem algorithm_bytes :
    (submission.image .keygen).byteSize + (submission.image .sign).byteSize +
    (submission.image .verify).byteSize = 23356 := by decide +kernel

theorem certificate : ShrincsGolf.Certificate submission 552000 :=
  ShrincsGolfCandidate.S2769.Draft.certificate_of_open ShrincsGolfCandidate.S2769.Machine.Sr.UO.msU

end ShrincsGolf.Challenge
