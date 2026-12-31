# Credential Veil — crypto-lab

Explore **BBS selective disclosure** over BLS12-381 in the browser. The age exercise checks a predicate over the hidden birth date without revealing it or the issuer signature. Fresh proof values support unlinkability at the proof layer. Revealed fields and context can still link presentations.

## What It Is

The baseline signs one six-field Ed25519 document. Passing that whole document to a verifier reveals every field, and sending the same signature can link presentations. [SD-JWT](https://www.rfc-editor.org/rfc/rfc9901.html#section-4.2.4) and [mobile driving licence designs](https://www.aamva.org/getmedia/bb4fee66-592d-4d39-813a-8fdfd910268a/MobileDLGuidelines1-5.pdf#page=35) support selective disclosure through other presentation mechanisms. In the BBS exhibit the issuer signs the six fields once. The holder creates a fresh proof of knowledge of that original signature, revealing the selected fields for that presentation. See [CFRG BBS draft-14 §3.5.3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-14#section-3.5.3).

**On the name:** this lab implements the CFRG draft's scheme, which the draft calls plain **BBS** — its signature is the pair `(A, e)`. **BBS+** is a distinct scheme: the Au–Susilo–Mu variant (*Constant-Size Dynamic k-TAA*, SCN 2006), whose signature carries an extra blinding scalar, `(A, e, s)`. The two are often conflated; this repo means the former throughout.

**What's real:** the BBS implementation on this page is hand-rolled to the draft's pseudocode (ciphersuite **BLS12-381-SHA-256**) on top of `@noble/curves` for the BLS12-381 pairing arithmetic, and passes the official fixture KATs — signing, verification, proof generation and proof verification. The Ed25519 baseline, the Pedersen-commitment age range proof, and the status-list bitstring are also real and run live.

**Tested BBS baseline:** [draft-14, 29 October 2026](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-14.txt),
with all 30 fixture files matched byte for byte to [publisher commit 434522c](https://github.com/decentralized-identity/bbs-signature/tree/434522cf17ad970707080a62ce5ac19bcdb82acd).
The SHA-256 BBS core is reviewed and tested against this numbered reference,
including publisher intermediate traces and malformed-input controls.
See the [baseline review](docs/bbs-baseline-review.md) and [source pins](docs/spec-provenance.md).
This remains a draft and does not validate the custom age-proof composition.

[CFRG draft-16, 15 December 2026](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-16#section-3.6.3) is the current base BBS draft as of 17 December. It removes SHAKE-256 from the base draft and retains draft-15’s explicit requirement that the holder verify the issuer’s signature before generating a proof. Credential Veil already does that in its base proof path. The tested SHA-256 implementation and vectors remain pinned to draft-14; this note does not establish draft-16 conformance.

**30 October 2026 correction:** draft-14 removes draft-13’s incorrect rejection of
zero signed messages. The BBS core now accepts an empty message list while still
binding the issuer key and header. That differs from one empty-valued message or
revealing no fields from a populated credential. The six-field demo is unchanged;
regression tests cover all three cases and tampered headers, keys and encodings.

**What's simulated:** the credential itself (issuer, wallet, fields) is a stage prop; keys are generated per session and live only in tab memory.

**Privacy scope:** standard BBS protects the proof value even when the issuer and verifiers collude. That does not establish privacy for a whole deployment: identifying disclosures, distinctive headers or issuer keys, revocation handles, and network metadata can still enable tracking. [Draft-14 §§3.3.7 and 5 (29 October 2026)](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-14#section-3.3.7) clarify this boundary. The declared SHA-256 BBS core is now checked against draft-14; the baseline review records the version comparison and input-domain change. The standard guarantee does not validate this lab's custom age-proof composition. **Not production crypto — a teaching demo.** The implementation is not constant-time and has seen no side-channel review.

One deliberate encoding deviation, for honesty: five credential fields are mapped to scalars exactly as the draft's signatures interface does (`messages_to_scalars`); the **DOB field is signed as its integer day count** so the age range proof can do arithmetic on it. The draft's core operations take scalars directly, so this stays within the core; only that one field's message-to-scalar mapping is custom. The age proof extends the draft's Fiat–Shamir challenge with the Pedersen-link and range-proof transcript (a standard sigma-protocol AND composition) — that extension is this lab's, not the draft's.

## Exhibits

1. **The problem: all-or-nothing disclosure** — prove "at least 18" with an Ed25519-signed credential and watch the verifier receive all six fields plus a reusable signature. Signature valid; privacy verdict: broken. The two indicators disagree on purpose.
2. **Selective disclosure (the headline)** — check exactly the fields to reveal; step through issuer-signs-once → holder-chooses → re-randomize-and-prove → verifier-checks-a-pairing, with the real artifacts at every step. The hidden fields aren't redacted on the verifier's side — they're *absent*, and the signature never appears. Then **break it yourself**: tamper a revealed value after proving and hand it to the real verifier.
3. **Randomized presentations** — present the same credential three times; the page counts and highlights shared 8-byte runs and reports repeated disclosed values. Flip to Ed25519 to see the identical signature, three times. The byte comparison illustrates randomization; it cannot prove unlinkability or diagnose a privacy failure from a matching run.
4. **Age ≥ 18 predicate** — a bit-decomposition range proof over a Pedersen commitment, challenge-linked into the BBS proof so the committed value *is* the signed DOB. The 15-bit proof establishes an inclusive difference of 0 to 32,767 days between the public cutoff and the hidden birth date. Older adults outside that window need a wider proof. The underage example is 16 on the UTC check date. Try that credential honestly (no proof exists), then force a forgery and watch the real verifier separate "genuine signature" from "impossible transcript".
5. **Revocation, the honest tension** — a real status-list bitstring. Revoke bit #17, check it as the verifier, and read the price: the index is a stable correlation handle that undoes the unlinkability you just saw. Stated, not solved.
6. **What hides what, from whom** — compare BBS, blind signatures, ring signatures and the whole-document Ed25519 baseline.

## When to Use It

- Teaching or learning what "anonymous credentials" and "selective disclosure" actually mean at the algebra level.
- Comparing BBS presentations with selective disclosure mechanisms used by other credential formats.
- Seeing why revocation is the hard open edge of credential privacy.
- **Do NOT use** this code to build a production wallet or issuer: it is a demo — no constant-time discipline, no key management, no protocol hardening, no audit.

## Live Demo

<https://systemslibrarian.github.io/crypto-lab-credential-veil/> — issue the credential, reveal any subset of the six fields, present three times and diff the bytes, prove age ≥ 18 without a birth date, then revoke and feel the tension.

## What Can Go Wrong

- **Reveal something identifying and unlinkability is gone** — cryptographic unlinkability cannot survive revealing your name at two verifiers.
- **The header/presentation-header carry context** — a unique presentation header chosen by a verifier is itself a tag; the draft discusses this tradeoff.
- **Revocation checks can re-link presentations** — any stable checkable handle (status-list index) is a correlation handle. ZK accumulator membership repairs this at real cost.
- **Collusion using identifying context** — standard BBS proof values remain protected against colluding issuers and verifiers. But those parties can match revealed identifiers, distinctive headers or per-holder issuer keys against issuance records. Protecting the proof value does not hide those accompanying values.
- **Bad randomness in proof generation** — BBS proof security leans on fresh uniform scalars per presentation; a repeated blinding scalar can leak hidden messages.

## Real-World Usage

- **draft-irtf-cfrg-bbs-signatures-14** (CFRG) — the work-in-progress reference for this lab's declared SHA-256 BBS baseline, with versioned publisher test vectors.
- **W3C Verifiable Credentials / Data Integrity BBS cryptosuites** — selective-disclosure VC presentations.
- **ISO mDL / mdoc privacy work** and government digital-identity pilots evaluating BBS for unlinkable age/attribute proofs.
- Lineage: CL signatures → Idemix (IBM), U-Prove (Microsoft), Hyperledger AnonCreds — the same problem, earlier algebra.

## How to Run Locally

```bash
npm ci
npm run dev        # local dev server
npm test           # unit tests incl. official spec KATs + adversarial suite
npm run build      # typecheck + production build
npm run test:a11y  # axe WCAG 2.1 A/AA gate — Chromium/Firefox/WebKit/mobile, dark theme (port 4620)
npm run bench      # reproducible performance numbers (see docs/benchmarks.md)
```

Requires Node 20.19+; CI uses Node 22.

## Build & Verify

- **102 unit tests** (Vitest), colocated in `src/`, executed by the CI gate before deploy —
  including a property-based/adversarial suite (`src/credential/adversarial.test.ts`)
  that byte-flips, truncates, and re-targets valid proofs and requires every mutation to
  fail closed.
- Six primitive compatibility controls cover BLS pairing cancellation and identity rejection, point encoding/scalar boundaries, and actual Ed25519 baseline signatures checked independently with native WebCrypto.
- **25 official spec KATs** from the draft-irtf-cfrg-bbs-signatures fixtures (BLS12-381-SHA-256): 10 signature, 15 proof — plus keypair, hash-to-scalar, 10 message-to-scalar cases, the full generator set (P1, Q1, H1–H10), and the mocked-RNG vectors, in `src/bbs/fixtures/`.
- **Accessibility gate:** `@axe-core/playwright` scans the production build in the configured **dark theme** at 1280px and 380px after driving every exhibit to its post-interaction state; zero WCAG 2.1 A/AA violations required for deploy (`.github/workflows/deploy.yml`). Light-theme verification is not established by this gate.
- **Browser matrix:** the a11y/interaction drive runs on Chromium, Firefox, WebKit, and
  a mobile (Pixel-7) project — four projects, dark-theme scans, serialized because
  parallel pairing math can starve a browser renderer.

## Reviewing the cryptography

Start with [docs/design-note.md](docs/design-note.md) — it states exactly what each
proof proves, separates standard BBS from this lab's extensions (the DOB scalar
encoding and the challenge-linked age predicate), and lists the known limitations.
Companions: [docs/threat-model.md](docs/threat-model.md) (who is protected from whom,
and what is out of scope) and [docs/spec-provenance.md](docs/spec-provenance.md) (which
draft text, which fixtures, which library versions). Security reports: see
[SECURITY.md](SECURITY.md). License: [MIT](LICENSE).

## Performance

All proof work runs in a **Web Worker** with `@noble/curves` (pure JS, no WASM), so the
page never freezes; the age-proof buttons stream coarse progress ("committing 15 bits…",
"checking the pairing…") and a cancel button hard-stops the worker mid-proof. A
selective-disclosure proof takes ~100 ms; prove-plus-verify for the age predicate is
~1.5 s of real group operations and a pairing. Reproducible numbers, proof sizes, and
methodology: [docs/benchmarks.md](docs/benchmarks.md) (`npm run bench`). Nothing is
precomputed or faked to hide the cost.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Issuance, presentation and research assumptions (12 October 2026)

[On the Concrete Security of BBS/BBS+ Signatures](https://eprint.iacr.org/2025/1093), received 11 June 2025, revised 22 October 2025 (ASIACRYPT 2025), gives q-signature key-recovery attacks comparable to Θ(q)-DL, about O(sqrt(p/q)) for suitable q. Here q concerns issuer-signature exposure, not the number of randomized credential presentations. [Tight Security for BBS Signatures](https://eprint.iacr.org/2025/1973), received 22 October 2025, revised 20 February 2026 (EUROCRYPT 2026), gives a tight q-SDH reduction for once-per-message issuance, covering deterministic signing; its multiple-randomized-signatures-on-one-message result is an algebraic proof-tightness limitation, not an exploit.

This lab derives CoreSign’s e deterministically from the signing key, signed tuple and domain. Repeating the same issuance yields the same signature artifact; changing a signed field or header changes its context. Presenting the existing credential generates fresh proof randomness without issuing a new signature. The live three-presentation exhibit demonstrates that distinction. These theorems do not prove this custom DOB/age composition or browser side-channel safety.

The active baseline is now [draft-14-sha256-20261030](docs/spec-provenance.md): numbered draft-14 plus an immutable publisher fixture/tooling snapshot, source review and executed vector/boundary tests. Existing fixture bytes are unchanged. The original editor-draft/download revision remains unknown and is retained as a brief historical note; it is no longer the active reference.

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST put **pairing-based cryptography** in the group to mitigate immediately, as part of the move to post-quantum cryptography. This lab computes pairings on BLS12-381, so that group includes it. The statement does not name BLS12-381, and it publishes no attack, cost, or security level. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Ed25519 baseline.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). Defines the Ed25519 signature used by the baseline exhibit.
- **Tested BBS draft baseline.** T. Looker, V. Kalos, A. Whitehead, M. Lodder, G. Bernstein. The BBS Signature Scheme. draft-irtf-cfrg-bbs-signatures-14, IRTF Internet-Draft, 29 October 2026. [Official draft (no DOI listed)](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-14.txt). Work in progress. Numbered draft associated with the lab’s documented draft-14 SHA-256 baseline; fixture provenance is recorded separately in docs/spec-provenance.md.
- **BBS signatures revisited.** Stefano Tessaro, Chenzhi Zhu. Revisiting BBS Signatures. Advances in Cryptology – EUROCRYPT 2023, LNCS, pp. 691–721, 2023. [doi:10.1007/978-3-031-30589-4_24](https://doi.org/10.1007/978-3-031-30589-4_24). A security analysis of BBS signatures; read it for the research behind the issuer signature whose knowledge Exhibits 2 to 4 prove without showing it.
- **Key-recovery analysis of BBS and BBS+.** Rutchathon Chairattana-Apirom, Stefano Tessaro. On the Concrete Security of BBS/BBS+ Signatures. Advances in Cryptology – ASIACRYPT 2025, LNCS, pp. 402–434, 2025. [doi:10.1007/978-981-95-5119-4_13](https://doi.org/10.1007/978-981-95-5119-4_13). Measures how much concrete security BBS and BBS+ keep, including issuer-key recovery whose cost depends on how many signatures an attacker sees; Exhibit 3’s note explains why that count is about issued signatures, not presentations.
- **Hashing to curve.** A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby, C. A. Wood. Hashing to Elliptic Curves. RFC 9380, RFC Editor, 2023. [doi:10.17487/RFC9380](https://doi.org/10.17487/RFC9380). Reference for the hash-to-curve operations used by the BBS point generators.
- **Later BBS draft discussed by the lab.** T. Looker, V. Kalos, A. Whitehead, M. Lodder, G. Bernstein. The BBS Signature Scheme. draft-irtf-cfrg-bbs-signatures-16, IRTF Internet-Draft, 15 December 2026. [Official draft (no DOI listed)](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-16). Work in progress. This is the later revision discussed in the existing status note; the lab’s tested baseline remains draft-14, with no draft-16 conformance claim.
- **SHA-256 function specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines SHA-256, the hash function used by this lab’s BLS12-381-SHA-256 BBS profile and supporting digest operations. The exact BBS transcript and message-to-scalar rules remain pinned to the separately linked draft-14 baseline.
- **Pedersen commitment foundation.** Torben Pryds Pedersen. Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing. Advances in Cryptology — CRYPTO ’91, LNCS 576, pp. 129–140, 1992. [doi:10.1007/3-540-46766-1_9](https://doi.org/10.1007/3-540-46766-1_9). Pedersen’s original work supplies the hiding commitment construction used in the lab’s custom age-proof layer. It is a commitment foundation, not a specification or validation of the BBS-plus-age-proof composition implemented here.
- **Accumulator-based revocation.** Jan Camenisch, Markulf Kohlweiss, Claudio Soriente. An Accumulator Based on Bilinear Maps and Efficient Revocation for Anonymous Credentials. Public Key Cryptography – PKC 2009, LNCS 5443, pp. 481–500, 2009. [doi:10.1007/978-3-642-00468-1_27](https://doi.org/10.1007/978-3-642-00468-1_27). A pairing-based accumulator for revoking anonymous credentials: the kind of ZK accumulator membership that Exhibit 5’s comparison table names as the repair for the status-list index.
- **Survey of anonymous credentials for wallets.** Christian Bormann, Anja Lehmann. SoK: Anonymous Credentials for Digital Identity Wallets. Security Standardisation Research, LNCS, pp. 3–25, 2026. [doi:10.1007/978-3-032-19567-8_1](https://doi.org/10.1007/978-3-032-19567-8_1). Surveys anonymous credential schemes for digital identity wallets, the setting of this lab’s credential, for a wider view than the comparison table in the last exhibit.

<!-- END GENERATED FURTHER READING -->

The page and this list are generated from `src/reading.json`; run `npm run reading:write` after editing it. `npm run reading:check` runs before the build. DOI and edition metadata are recorded in [docs/doi-verification.json](docs/doi-verification.json). This bibliographic check does not establish a complete literature review or change the tested BBS baseline.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
- [Blind Sign](https://systemslibrarian.github.io/crypto-lab-blind-sign/)
- [Bulletproofs](https://systemslibrarian.github.io/crypto-lab-bulletproofs/)
- [Ring Sign](https://systemslibrarian.github.io/crypto-lab-ring-sign/)
- [Accumulator](https://systemslibrarian.github.io/crypto-lab-accumulator/)

<!-- END GENERATED RELATED DEMOS -->
