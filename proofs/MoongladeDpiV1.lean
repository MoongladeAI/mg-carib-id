/-
  mg-carib-id :: MG-RFC-0030 Regional DPI VC Signing Provider Invariants (Lean 4)
-/

namespace Moonglade.CaribId.MoongladeDpiV1

structure DpiCoSign where
  moongladeSigned : Bool
  ministrySigned : Bool
  hashMatches : Bool

def verifyCoSign (c : DpiCoSign) (requireMinistry : Bool) : Bool :=
  c.hashMatches && c.moongladeSigned && (!requireMinistry || c.ministrySigned)

theorem ministry_signoff_required_when_enforced (c : DpiCoSign) (hm : c.ministrySigned = false) :
    verifyCoSign c true = false := by
  simp [verifyCoSign, hm]

end Moonglade.CaribId.MoongladeDpiV1
