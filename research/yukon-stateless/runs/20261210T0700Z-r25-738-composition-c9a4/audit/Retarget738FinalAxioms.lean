import Solution

/-!
Final-export diagnostic for the frozen accepted-#738-keygen / R25-sign-and-verify hybrid.
This file is outside the submission and is not a replacement for the trusted
challenge comparator or its independent proof replay.
-/

set_option Elab.async false
set_option maxRecDepth 200000
set_option maxHeartbeats 0
set_option pp.width 100000

#check (ShrincsGolf.Challenge.submission : ShrincsGolf.Submission)
#check (ShrincsGolf.Challenge.signature_bytes :
  ShrincsGolf.Challenge.submission.sizes.signature = 2760)
#check (ShrincsGolf.Challenge.layout_offsets :
  ShrincsGolf.Challenge.submission.layout =
    { message := 48, secretKey := 0, publicKey := 32, signature := 80 })
#check (ShrincsGolf.Challenge.algorithm_bytes :
  (ShrincsGolf.Challenge.submission.image .keygen).byteSize +
  (ShrincsGolf.Challenge.submission.image .sign).byteSize +
  (ShrincsGolf.Challenge.submission.image .verify).byteSize = 23356)
#check (ShrincsGolf.Challenge.certificate :
  ShrincsGolf.Certificate ShrincsGolf.Challenge.submission 552000)

#print axioms ShrincsGolf.Challenge.submission
#print axioms ShrincsGolf.Challenge.signature_bytes
#print axioms ShrincsGolf.Challenge.layout_offsets
#print axioms ShrincsGolf.Challenge.algorithm_bytes
#print axioms ShrincsGolf.Challenge.certificate
