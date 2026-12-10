import SignCoverage15

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0
set_option Elab.async false

def signTargetBlock0 : List (Word × Word) := (signTargetWords.drop 0).take 16
theorem signTargetBlock0_checked :
    FiniteMemory.agreesWith signTargetBlock0 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock1 : List (Word × Word) := (signTargetWords.drop 16).take 16
theorem signTargetBlock1_checked :
    FiniteMemory.agreesWith signTargetBlock1 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock2 : List (Word × Word) := (signTargetWords.drop 32).take 16
theorem signTargetBlock2_checked :
    FiniteMemory.agreesWith signTargetBlock2 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock3 : List (Word × Word) := (signTargetWords.drop 48).take 16
theorem signTargetBlock3_checked :
    FiniteMemory.agreesWith signTargetBlock3 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock4 : List (Word × Word) := (signTargetWords.drop 64).take 16
theorem signTargetBlock4_checked :
    FiniteMemory.agreesWith signTargetBlock4 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock5 : List (Word × Word) := (signTargetWords.drop 80).take 16
theorem signTargetBlock5_checked :
    FiniteMemory.agreesWith signTargetBlock5 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock6 : List (Word × Word) := (signTargetWords.drop 96).take 16
theorem signTargetBlock6_checked :
    FiniteMemory.agreesWith signTargetBlock6 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock7 : List (Word × Word) := (signTargetWords.drop 112).take 16
theorem signTargetBlock7_checked :
    FiniteMemory.agreesWith signTargetBlock7 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock8 : List (Word × Word) := (signTargetWords.drop 128).take 16
theorem signTargetBlock8_checked :
    FiniteMemory.agreesWith signTargetBlock8 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock9 : List (Word × Word) := (signTargetWords.drop 144).take 16
theorem signTargetBlock9_checked :
    FiniteMemory.agreesWith signTargetBlock9 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock10 : List (Word × Word) := (signTargetWords.drop 160).take 16
theorem signTargetBlock10_checked :
    FiniteMemory.agreesWith signTargetBlock10 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock11 : List (Word × Word) := (signTargetWords.drop 176).take 16
theorem signTargetBlock11_checked :
    FiniteMemory.agreesWith signTargetBlock11 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock12 : List (Word × Word) := (signTargetWords.drop 192).take 16
theorem signTargetBlock12_checked :
    FiniteMemory.agreesWith signTargetBlock12 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock13 : List (Word × Word) := (signTargetWords.drop 208).take 16
theorem signTargetBlock13_checked :
    FiniteMemory.agreesWith signTargetBlock13 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock14 : List (Word × Word) := (signTargetWords.drop 224).take 16
theorem signTargetBlock14_checked :
    FiniteMemory.agreesWith signTargetBlock14 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock15 : List (Word × Word) := (signTargetWords.drop 240).take 16
theorem signTargetBlock15_checked :
    FiniteMemory.agreesWith signTargetBlock15 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock16 : List (Word × Word) := (signTargetWords.drop 256).take 16
theorem signTargetBlock16_checked :
    FiniteMemory.agreesWith signTargetBlock16 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock17 : List (Word × Word) := (signTargetWords.drop 272).take 16
theorem signTargetBlock17_checked :
    FiniteMemory.agreesWith signTargetBlock17 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock18 : List (Word × Word) := (signTargetWords.drop 288).take 16
theorem signTargetBlock18_checked :
    FiniteMemory.agreesWith signTargetBlock18 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock19 : List (Word × Word) := (signTargetWords.drop 304).take 16
theorem signTargetBlock19_checked :
    FiniteMemory.agreesWith signTargetBlock19 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock20 : List (Word × Word) := (signTargetWords.drop 320).take 16
theorem signTargetBlock20_checked :
    FiniteMemory.agreesWith signTargetBlock20 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock21 : List (Word × Word) := (signTargetWords.drop 336).take 16
theorem signTargetBlock21_checked :
    FiniteMemory.agreesWith signTargetBlock21 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock22 : List (Word × Word) := (signTargetWords.drop 352).take 16
theorem signTargetBlock22_checked :
    FiniteMemory.agreesWith signTargetBlock22 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock23 : List (Word × Word) := (signTargetWords.drop 368).take 16
theorem signTargetBlock23_checked :
    FiniteMemory.agreesWith signTargetBlock23 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock24 : List (Word × Word) := (signTargetWords.drop 384).take 16
theorem signTargetBlock24_checked :
    FiniteMemory.agreesWith signTargetBlock24 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock25 : List (Word × Word) := (signTargetWords.drop 400).take 16
theorem signTargetBlock25_checked :
    FiniteMemory.agreesWith signTargetBlock25 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock26 : List (Word × Word) := (signTargetWords.drop 416).take 16
theorem signTargetBlock26_checked :
    FiniteMemory.agreesWith signTargetBlock26 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock27 : List (Word × Word) := (signTargetWords.drop 432).take 16
theorem signTargetBlock27_checked :
    FiniteMemory.agreesWith signTargetBlock27 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock28 : List (Word × Word) := (signTargetWords.drop 448).take 16
theorem signTargetBlock28_checked :
    FiniteMemory.agreesWith signTargetBlock28 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock29 : List (Word × Word) := (signTargetWords.drop 464).take 16
theorem signTargetBlock29_checked :
    FiniteMemory.agreesWith signTargetBlock29 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock30 : List (Word × Word) := (signTargetWords.drop 480).take 16
theorem signTargetBlock30_checked :
    FiniteMemory.agreesWith signTargetBlock30 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock31 : List (Word × Word) := (signTargetWords.drop 496).take 16
theorem signTargetBlock31_checked :
    FiniteMemory.agreesWith signTargetBlock31 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock32 : List (Word × Word) := (signTargetWords.drop 512).take 16
theorem signTargetBlock32_checked :
    FiniteMemory.agreesWith signTargetBlock32 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock33 : List (Word × Word) := (signTargetWords.drop 528).take 16
theorem signTargetBlock33_checked :
    FiniteMemory.agreesWith signTargetBlock33 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock34 : List (Word × Word) := (signTargetWords.drop 544).take 16
theorem signTargetBlock34_checked :
    FiniteMemory.agreesWith signTargetBlock34 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock35 : List (Word × Word) := (signTargetWords.drop 560).take 16
theorem signTargetBlock35_checked :
    FiniteMemory.agreesWith signTargetBlock35 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock36 : List (Word × Word) := (signTargetWords.drop 576).take 16
theorem signTargetBlock36_checked :
    FiniteMemory.agreesWith signTargetBlock36 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock37 : List (Word × Word) := (signTargetWords.drop 592).take 16
theorem signTargetBlock37_checked :
    FiniteMemory.agreesWith signTargetBlock37 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock38 : List (Word × Word) := (signTargetWords.drop 608).take 16
theorem signTargetBlock38_checked :
    FiniteMemory.agreesWith signTargetBlock38 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock39 : List (Word × Word) := (signTargetWords.drop 624).take 16
theorem signTargetBlock39_checked :
    FiniteMemory.agreesWith signTargetBlock39 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock40 : List (Word × Word) := (signTargetWords.drop 640).take 16
theorem signTargetBlock40_checked :
    FiniteMemory.agreesWith signTargetBlock40 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock41 : List (Word × Word) := (signTargetWords.drop 656).take 16
theorem signTargetBlock41_checked :
    FiniteMemory.agreesWith signTargetBlock41 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock42 : List (Word × Word) := (signTargetWords.drop 672).take 16
theorem signTargetBlock42_checked :
    FiniteMemory.agreesWith signTargetBlock42 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock43 : List (Word × Word) := (signTargetWords.drop 688).take 16
theorem signTargetBlock43_checked :
    FiniteMemory.agreesWith signTargetBlock43 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock44 : List (Word × Word) := (signTargetWords.drop 704).take 16
theorem signTargetBlock44_checked :
    FiniteMemory.agreesWith signTargetBlock44 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock45 : List (Word × Word) := (signTargetWords.drop 720).take 16
theorem signTargetBlock45_checked :
    FiniteMemory.agreesWith signTargetBlock45 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock46 : List (Word × Word) := (signTargetWords.drop 736).take 16
theorem signTargetBlock46_checked :
    FiniteMemory.agreesWith signTargetBlock46 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock47 : List (Word × Word) := (signTargetWords.drop 752).take 16
theorem signTargetBlock47_checked :
    FiniteMemory.agreesWith signTargetBlock47 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock48 : List (Word × Word) := (signTargetWords.drop 768).take 16
theorem signTargetBlock48_checked :
    FiniteMemory.agreesWith signTargetBlock48 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock49 : List (Word × Word) := (signTargetWords.drop 784).take 16
theorem signTargetBlock49_checked :
    FiniteMemory.agreesWith signTargetBlock49 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock50 : List (Word × Word) := (signTargetWords.drop 800).take 16
theorem signTargetBlock50_checked :
    FiniteMemory.agreesWith signTargetBlock50 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock51 : List (Word × Word) := (signTargetWords.drop 816).take 16
theorem signTargetBlock51_checked :
    FiniteMemory.agreesWith signTargetBlock51 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock52 : List (Word × Word) := (signTargetWords.drop 832).take 16
theorem signTargetBlock52_checked :
    FiniteMemory.agreesWith signTargetBlock52 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock53 : List (Word × Word) := (signTargetWords.drop 848).take 16
theorem signTargetBlock53_checked :
    FiniteMemory.agreesWith signTargetBlock53 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock54 : List (Word × Word) := (signTargetWords.drop 864).take 16
theorem signTargetBlock54_checked :
    FiniteMemory.agreesWith signTargetBlock54 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock55 : List (Word × Word) := (signTargetWords.drop 880).take 16
theorem signTargetBlock55_checked :
    FiniteMemory.agreesWith signTargetBlock55 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock56 : List (Word × Word) := (signTargetWords.drop 896).take 16
theorem signTargetBlock56_checked :
    FiniteMemory.agreesWith signTargetBlock56 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock57 : List (Word × Word) := (signTargetWords.drop 912).take 16
theorem signTargetBlock57_checked :
    FiniteMemory.agreesWith signTargetBlock57 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock58 : List (Word × Word) := (signTargetWords.drop 928).take 16
theorem signTargetBlock58_checked :
    FiniteMemory.agreesWith signTargetBlock58 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock59 : List (Word × Word) := (signTargetWords.drop 944).take 16
theorem signTargetBlock59_checked :
    FiniteMemory.agreesWith signTargetBlock59 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock60 : List (Word × Word) := (signTargetWords.drop 960).take 16
theorem signTargetBlock60_checked :
    FiniteMemory.agreesWith signTargetBlock60 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock61 : List (Word × Word) := (signTargetWords.drop 976).take 16
theorem signTargetBlock61_checked :
    FiniteMemory.agreesWith signTargetBlock61 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock62 : List (Word × Word) := (signTargetWords.drop 992).take 16
theorem signTargetBlock62_checked :
    FiniteMemory.agreesWith signTargetBlock62 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock63 : List (Word × Word) := (signTargetWords.drop 1008).take 16
theorem signTargetBlock63_checked :
    FiniteMemory.agreesWith signTargetBlock63 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock64 : List (Word × Word) := (signTargetWords.drop 1024).take 16
theorem signTargetBlock64_checked :
    FiniteMemory.agreesWith signTargetBlock64 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock65 : List (Word × Word) := (signTargetWords.drop 1040).take 16
theorem signTargetBlock65_checked :
    FiniteMemory.agreesWith signTargetBlock65 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock66 : List (Word × Word) := (signTargetWords.drop 1056).take 16
theorem signTargetBlock66_checked :
    FiniteMemory.agreesWith signTargetBlock66 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock67 : List (Word × Word) := (signTargetWords.drop 1072).take 16
theorem signTargetBlock67_checked :
    FiniteMemory.agreesWith signTargetBlock67 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock68 : List (Word × Word) := (signTargetWords.drop 1088).take 16
theorem signTargetBlock68_checked :
    FiniteMemory.agreesWith signTargetBlock68 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock69 : List (Word × Word) := (signTargetWords.drop 1104).take 16
theorem signTargetBlock69_checked :
    FiniteMemory.agreesWith signTargetBlock69 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock70 : List (Word × Word) := (signTargetWords.drop 1120).take 16
theorem signTargetBlock70_checked :
    FiniteMemory.agreesWith signTargetBlock70 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock71 : List (Word × Word) := (signTargetWords.drop 1136).take 16
theorem signTargetBlock71_checked :
    FiniteMemory.agreesWith signTargetBlock71 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock72 : List (Word × Word) := (signTargetWords.drop 1152).take 16
theorem signTargetBlock72_checked :
    FiniteMemory.agreesWith signTargetBlock72 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock73 : List (Word × Word) := (signTargetWords.drop 1168).take 16
theorem signTargetBlock73_checked :
    FiniteMemory.agreesWith signTargetBlock73 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock74 : List (Word × Word) := (signTargetWords.drop 1184).take 16
theorem signTargetBlock74_checked :
    FiniteMemory.agreesWith signTargetBlock74 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock75 : List (Word × Word) := (signTargetWords.drop 1200).take 16
theorem signTargetBlock75_checked :
    FiniteMemory.agreesWith signTargetBlock75 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock76 : List (Word × Word) := (signTargetWords.drop 1216).take 16
theorem signTargetBlock76_checked :
    FiniteMemory.agreesWith signTargetBlock76 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock77 : List (Word × Word) := (signTargetWords.drop 1232).take 16
theorem signTargetBlock77_checked :
    FiniteMemory.agreesWith signTargetBlock77 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock78 : List (Word × Word) := (signTargetWords.drop 1248).take 16
theorem signTargetBlock78_checked :
    FiniteMemory.agreesWith signTargetBlock78 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock79 : List (Word × Word) := (signTargetWords.drop 1264).take 16
theorem signTargetBlock79_checked :
    FiniteMemory.agreesWith signTargetBlock79 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock80 : List (Word × Word) := (signTargetWords.drop 1280).take 16
theorem signTargetBlock80_checked :
    FiniteMemory.agreesWith signTargetBlock80 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock81 : List (Word × Word) := (signTargetWords.drop 1296).take 16
theorem signTargetBlock81_checked :
    FiniteMemory.agreesWith signTargetBlock81 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock82 : List (Word × Word) := (signTargetWords.drop 1312).take 16
theorem signTargetBlock82_checked :
    FiniteMemory.agreesWith signTargetBlock82 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock83 : List (Word × Word) := (signTargetWords.drop 1328).take 16
theorem signTargetBlock83_checked :
    FiniteMemory.agreesWith signTargetBlock83 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock84 : List (Word × Word) := (signTargetWords.drop 1344).take 16
theorem signTargetBlock84_checked :
    FiniteMemory.agreesWith signTargetBlock84 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock85 : List (Word × Word) := (signTargetWords.drop 1360).take 16
theorem signTargetBlock85_checked :
    FiniteMemory.agreesWith signTargetBlock85 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock86 : List (Word × Word) := (signTargetWords.drop 1376).take 16
theorem signTargetBlock86_checked :
    FiniteMemory.agreesWith signTargetBlock86 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock87 : List (Word × Word) := (signTargetWords.drop 1392).take 16
theorem signTargetBlock87_checked :
    FiniteMemory.agreesWith signTargetBlock87 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock88 : List (Word × Word) := (signTargetWords.drop 1408).take 16
theorem signTargetBlock88_checked :
    FiniteMemory.agreesWith signTargetBlock88 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock89 : List (Word × Word) := (signTargetWords.drop 1424).take 16
theorem signTargetBlock89_checked :
    FiniteMemory.agreesWith signTargetBlock89 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock90 : List (Word × Word) := (signTargetWords.drop 1440).take 16
theorem signTargetBlock90_checked :
    FiniteMemory.agreesWith signTargetBlock90 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock91 : List (Word × Word) := (signTargetWords.drop 1456).take 16
theorem signTargetBlock91_checked :
    FiniteMemory.agreesWith signTargetBlock91 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock92 : List (Word × Word) := (signTargetWords.drop 1472).take 16
theorem signTargetBlock92_checked :
    FiniteMemory.agreesWith signTargetBlock92 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock93 : List (Word × Word) := (signTargetWords.drop 1488).take 16
theorem signTargetBlock93_checked :
    FiniteMemory.agreesWith signTargetBlock93 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock94 : List (Word × Word) := (signTargetWords.drop 1504).take 16
theorem signTargetBlock94_checked :
    FiniteMemory.agreesWith signTargetBlock94 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock95 : List (Word × Word) := (signTargetWords.drop 1520).take 16
theorem signTargetBlock95_checked :
    FiniteMemory.agreesWith signTargetBlock95 sgGlobalWords470 = true := by decide +kernel

def signTargetBlock96 : List (Word × Word) := (signTargetWords.drop 1536).take 16
theorem signTargetBlock96_checked :
    FiniteMemory.agreesWith signTargetBlock96 sgGlobalWords470 = true := by decide +kernel

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
