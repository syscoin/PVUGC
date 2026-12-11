import PartialWord

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

set_option maxRecDepth 200000
set_option maxHeartbeats 0

/- These compare lists directly.  Lookup-order invariance is proved separately
from unique keys, avoiding a separate whole-table lookup for every word. -/
theorem keygen_raw_writes_reversed :
    mixedWrites 0xfffd00#64 keygenRawWords [] =
      (wordsAt 0xfffd00#64 keygenRawWords).reverse := by decide +kernel

theorem sign_raw_writes_reversed :
    mixedWrites 0xffe7f0#64 signRawWords [] =
      (wordsAt 0xffe7f0#64 signRawWords).reverse := by decide +kernel

theorem keygen_packed_writes_reversed :
    mixedWrites 0xfffee0#64 (keygenPackedWords.take 35) [] =
      (wordsAt 0xfffee0#64 (keygenPackedWords.take 35)).reverse := by decide +kernel

theorem sign_packed_writes_reversed :
    mixedWrites 0xfff690#64 (signPackedWords.take 301) [] =
      (wordsAt 0xfff690#64 (signPackedWords.take 301)).reverse := by decide +kernel

theorem keygen_packed_word_tail :
    wordsAt 0xfffee0#64 keygenPackedWords =
      wordsAt 0xfffee0#64 (keygenPackedWords.take 35) ++ [(0xfffff8#64, 0#64)] := by
  decide +kernel

theorem sign_packed_word_tail :
    wordsAt 0xfff690#64 signPackedWords =
      wordsAt 0xfff690#64 (signPackedWords.take 301) ++ [(0xfffff8#64, 0#64)] := by
  decide +kernel

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
