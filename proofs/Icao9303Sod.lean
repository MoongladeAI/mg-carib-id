/-
  mg-carib-id :: ICAO 9303 SOD / Smart-Card eID Invariants (Lean 4)
  Covers Barbados Trident ID, Jamaica NIDS, and CARICOM ePassports.
-/

namespace Moonglade.CaribId.Icao9303

structure SodCheck where
  cscaTrusted : Bool
  dsCertValid : Bool
  ldsHashMatches : Bool

def verifySod (c : SodCheck) : Bool :=
  c.cscaTrusted && c.dsCertValid && c.ldsHashMatches

theorem sod_requires_csca_trust (c : SodCheck) (h : c.cscaTrusted = false) :
    verifySod c = false := by
  simp [verifySod, h]

theorem sod_requires_lds_integrity (c : SodCheck) (h : c.ldsHashMatches = false) :
    verifySod c = false := by
  simp [verifySod, h]

end Moonglade.CaribId.Icao9303
