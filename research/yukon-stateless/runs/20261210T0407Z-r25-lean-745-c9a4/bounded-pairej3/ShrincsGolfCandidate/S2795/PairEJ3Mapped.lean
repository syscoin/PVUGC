import ShrincsGolfCandidate.S2795.PairEJ3Bounds

/-! Each table block is checked separately by the unmodified Lean kernel. -/
set_option Elab.async false
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
namespace P512G.PairEJ3Bounded

theorem owner_block_00 :
    (((choices15.drop (16 * 0)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 0)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_01 :
    (((choices15.drop (16 * 1)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 1)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_02 :
    (((choices15.drop (16 * 2)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 2)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_03 :
    (((choices15.drop (16 * 3)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 3)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_04 :
    (((choices15.drop (16 * 4)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 4)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_05 :
    (((choices15.drop (16 * 5)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 5)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_06 :
    (((choices15.drop (16 * 6)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 6)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_07 :
    (((choices15.drop (16 * 7)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 7)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_08 :
    (((choices15.drop (16 * 8)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 8)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_09 :
    (((choices15.drop (16 * 9)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 9)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_10 :
    (((choices15.drop (16 * 10)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 10)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_11 :
    (((choices15.drop (16 * 11)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 11)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_12 :
    (((choices15.drop (16 * 12)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 12)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_13 :
    (((choices15.drop (16 * 13)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 13)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_14 :
    (((choices15.drop (16 * 14)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 14)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_15 :
    (((choices15.drop (16 * 15)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 15)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_16 :
    (((choices15.drop (16 * 16)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 16)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_block_17 :
    (((choices15.drop (16 * 17)).take 16).map (tJ 8 R01 sums15 15)) =
      (owners15.drop (16 * 17)).take 16 :=
  e3_eq _ _ (by decide +kernel)

theorem owner_map_eq :
    choices15.map (tJ 8 R01 sums15 15) = owners15 := by
  apply map_eq_of_blocks (tJ 8 R01 sums15 15) choices15 owners15 16 18
    (by decide +kernel) (by decide +kernel)
  intro i hi
  interval_cases i
  · exact owner_block_00
  · exact owner_block_01
  · exact owner_block_02
  · exact owner_block_03
  · exact owner_block_04
  · exact owner_block_05
  · exact owner_block_06
  · exact owner_block_07
  · exact owner_block_08
  · exact owner_block_09
  · exact owner_block_10
  · exact owner_block_11
  · exact owner_block_12
  · exact owner_block_13
  · exact owner_block_14
  · exact owner_block_15
  · exact owner_block_16
  · exact owner_block_17

theorem projection_block_00 :
    (((owners15.drop (32 * 0)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 0)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_block_01 :
    (((owners15.drop (32 * 1)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 1)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_block_02 :
    (((owners15.drop (32 * 2)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 2)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_block_03 :
    (((owners15.drop (32 * 3)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 3)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_block_04 :
    (((owners15.drop (32 * 4)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 4)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_block_05 :
    (((owners15.drop (32 * 5)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 5)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_block_06 :
    (((owners15.drop (32 * 6)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 6)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_block_07 :
    (((owners15.drop (32 * 7)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 7)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_block_08 :
    (((owners15.drop (32 * 8)).take 32).map (prJ 8 PI)) =
      (projected15.drop (32 * 8)).take 32 :=
  e3_eq _ _ (by decide +kernel)

theorem projection_map_eq :
    owners15.map (prJ 8 PI) = projected15 := by
  apply map_eq_of_blocks (prJ 8 PI) owners15 projected15 32 9
    (by decide +kernel) (by decide +kernel)
  intro i hi
  interval_cases i
  · exact projection_block_00
  · exact projection_block_01
  · exact projection_block_02
  · exact projection_block_03
  · exact projection_block_04
  · exact projection_block_05
  · exact projection_block_06
  · exact projection_block_07
  · exact projection_block_08

theorem owners15_eq : KU 8 R01 weight15 sums15 15 = owners15 := by
  rw [KU, fL_eq, choices15_eq, mp_eq]
  exact owner_map_eq

theorem projected15_eq : mp (prJ 8 PI) owners15 = projected15 := by
  rw [mp_eq]
  exact projection_map_eq

end P512G.PairEJ3Bounded
