/-
  mg-carib-id :: W3C Verifiable Credentials 2.0 / CARICOM DPI Invariants (Lean 4)
-/

namespace Moonglade.CaribId.W3cVc20

structure VcCheck where
  jcsCanonical : Bool
  issuerResolved : Bool
  proofValid : Bool

def verifyVc (c : VcCheck) : Bool :=
  c.jcsCanonical && c.issuerResolved && c.proofValid

theorem vc_rejects_non_canonical_payload (c : VcCheck) (h : c.jcsCanonical = false) :
    verifyVc c = false := by
  simp [verifyVc, h]

end Moonglade.CaribId.W3cVc20
