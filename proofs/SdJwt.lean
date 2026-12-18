/-
  mg-carib-id :: IETF SD-JWT Selective Disclosure Invariants (Lean 4)
-/

namespace Moonglade.CaribId.SdJwt

def disclosureAuthorized (recordedDigests : List String) (presentedDigest : String) : Bool :=
  recordedDigests.contains presentedDigest

theorem empty_digests_rejects_all_disclosures (d : String) :
    disclosureAuthorized [] d = false := by
  rfl

end Moonglade.CaribId.SdJwt
