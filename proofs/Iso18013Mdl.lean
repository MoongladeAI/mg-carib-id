/-
  mg-carib-id :: ISO/IEC 18013-5 mDL / Mobile ID Invariants (Lean 4)
-/

namespace Moonglade.CaribId.Iso18013Mdl

structure MdlCheck where
  iacaTrusted : Bool
  msoSignatureValid : Bool
  deviceAuthValid : Bool

def verifyMdl (c : MdlCheck) : Bool :=
  c.iacaTrusted && c.msoSignatureValid && c.deviceAuthValid

theorem mdl_fails_closed_without_iaca (c : MdlCheck) (h : c.iacaTrusted = false) :
    verifyMdl c = false := by
  simp [verifyMdl, h]

end Moonglade.CaribId.Iso18013Mdl
