/-
  mg-carib-id :: Core Fail-Closed Verification Invariants (Lean 4)
  Authored by Moonglade AI Studio (Barbados) — co-signable by CARICOM Ministries.
-/

namespace Moonglade.CaribId.Core

inductive RejectionReason where
  | UnsupportedStandard
  | UntrustedIssuer
  | Revoked
  | Expired
  | NotYetValid
  | ScopeMismatch
  | InvalidSignature
  | DisclosureMismatch
  | MalformedEnvelope
  deriving DecidableEq, Repr

inductive Verdict where
  | Verified (credentialId : String)
  | Rejected (reason : RejectionReason)
  deriving DecidableEq, Repr

structure VerifyInput where
  credentialId : String
  issuerTrusted : Bool
  isRevoked : Bool
  issuedAt : Nat
  expiresAt : Nat
  nowUnix : Nat
  credentialScope : String
  expectedScope : String
  signatureValid : Bool
  disclosuresValid : Bool

def verifyCore (inp : VerifyInput) : Verdict :=
  if !inp.issuerTrusted then Verdict.Rejected .UntrustedIssuer
  else if inp.isRevoked then Verdict.Rejected .Revoked
  else if inp.nowUnix < inp.issuedAt then Verdict.Rejected .NotYetValid
  else if inp.nowUnix > inp.expiresAt then Verdict.Rejected .Expired
  else if inp.credentialScope != inp.expectedScope then Verdict.Rejected .ScopeMismatch
  else if !inp.signatureValid then Verdict.Rejected .InvalidSignature
  else if !inp.disclosuresValid then Verdict.Rejected .DisclosureMismatch
  else Verdict.Verified inp.credentialId

theorem untrusted_issuer_always_rejected (inp : VerifyInput)
    (h : inp.issuerTrusted = false) :
    verifyCore inp = Verdict.Rejected .UntrustedIssuer := by
  simp [verifyCore, h]

theorem revoked_credential_always_rejected (inp : VerifyInput)
    (ht : inp.issuerTrusted = true) (hr : inp.isRevoked = true) :
    verifyCore inp = Verdict.Rejected .Revoked := by
  simp [verifyCore, ht, hr]

theorem cross_ministry_replay_impossible (inp : VerifyInput)
    (ht : inp.issuerTrusted = true)
    (hr : inp.isRevoked = false)
    (h1 : ¬(inp.nowUnix < inp.issuedAt))
    (h2 : ¬(inp.nowUnix > inp.expiresAt))
    (hscope : inp.credentialScope ≠ inp.expectedScope) :
    verifyCore inp = Verdict.Rejected .ScopeMismatch := by
  simp [verifyCore, ht, hr, h1, h2, hscope]

end Moonglade.CaribId.Core
