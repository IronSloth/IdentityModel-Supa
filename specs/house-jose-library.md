# Spec: House JOSE Library for .NET

| Field | Value |
| --- | --- |
| Slug | `house-jose-library` |
| Created | 2026-12-24 |
| Stage | `approved` |
| Track | `full` |
| Brief | ✅ complete |
| PRD | ✅ complete |
| Technical Plan | ✅ complete |

**Test-first:** acceptance

_Every spec is TDD, and `acceptance` is the only value: each AC observable below the browser is covered by a §3.4 chain of stubs → failing acceptance tests → implementation, one chain per test seam. A spec reading `none`, or with no such line, was written before 2026-11-18 and is a record. To execute it again, the Architect first adds TDD chains to §3 and sets this line to `acceptance`, Stage returns to `draft`, and Fred approves it again at Gate 2._

**Spec rules:** v2

_A spec without this exact line began Stage 0 under the earlier rules, so Gate 1 skips its newer checks and the readiness review raises no finding for content an earlier stage was never asked to write._

> One feature, one file. Three sections, three owners, plus the Architect's kernel. Section owners never edit
> another owner's section — contradictions are reported upward, not silently patched.
> The `Stage` row is the Architect's. It reads `draft` until Fred approves at Gate 2,
> when the Architect sets it to `approved`.
> The `Track` row is the Architect's too: `full` is the default, `light (proposed)` is the Architect's
> proposal for a plan of one PR and at most 3 items, and `light` is recorded only when Fred picks the
> light track at Gate 2; a spec with no `Track` row reads as `full`.

---

## 0. Kernel

<!-- OWNER: Architect. No other agent may edit this section. -->

_Written at Stage 3, before Gate 2, and rewritten in the same edit as any later §3 revision. At
most 20 non-blank lines, heading excluded. Each bullet is non-empty and ends with the body IDs it
summarizes, in parentheses. Where this section and the body disagree, the body wins._

- **Purpose:** ValhallaTech's .NET 11 apps and APIs get tokens made and checked by the house rules, by naming only their issuer and audience. (G-1, G-2, G-3, G-19)
- **Capabilities:** Two packages that sign, check, encrypt and open tokens with the house algorithms, refuse everything else, drop withdrawn keys within 1 hour, sign through OpenBao, check DPoP proofs for APIs with Microsoft's checker, and add repaired password rules. (R-1, R-2, R-3, R-18, R-19, R-23, R-27, C-12, AD-30, AD-31)
- **Constraints:** Built on Microsoft.IdentityModel, .NET 11 and C# 15 only. Core checks can never be turned off. Tests come first and pass on Windows and Linux. 1.0.0 needs the security approval and then Fred's yes. (C-2, C-5, C-16, C-18, C-19, C-20)
- **Non-goals:** Other algorithms, EdDSA, refresh tokens, a sign-in server, opening tokens with a vault key, a sample app and nuget.org. (NG-1, NG-2, NG-4, NG-5, NG-8, NG-10)
- **Success signal:** 1.0.0 is on the private feed after every gate. A new API writes 2 token settings instead of 6, and no released version wrongly accepts a token. (AC-55, M-1, M-3)

---

## 1. Brief

<!-- OWNER: Analyst. No other agent may edit this section. -->

**Status:** ✅ complete

**Sources cited by short name.** "House algorithm rules" are ValhallaTech's written rules for tokens. "House attack research" is the approved report of 2026-12-20. "The earlier spec" is `net10-four-pillar-hardening`, readable at commit `040afc1`; its IDs are always written with "earlier spec" in front. Plain `R1-Q1` style IDs are in §1.8.

### 1.1 Problem statement

_What is wrong / missing today, in the user's terms. No solution language._

ValhallaTech has written rules for how its apps sign, encrypt and check tokens. No .NET library follows those rules as it comes, so every .NET app has to know them all and apply them by hand.

- **This library does not cover the house list.** It signs with EdDSA only, which the house rules forbid for new tokens. It offers none of the algorithms they allow.
- **Microsoft.IdentityModel covers most of the list, but not all of it, and leaves the rules to the app.** It does not create tokens encrypted with A256GCM, the house default *(trial run by the coordinating session, 2026-12-24, version 8.26.0, .NET 11.0.1, Windows)*. It lets each app decide which algorithms, token types, keys and curves to accept. An app that misses one of those settings still appears to work.
- **Two needs have no house answer in .NET.** One is signing with a key that never leaves a vault. The other is DPoP (RFC 9449), where the caller proves it holds the key its token was issued for. The house attack research found no DPoP proof check in ASP.NET Core's own bearer sign-in.
- **Nothing shows that house tokens work across systems.** No test covers Linux and Windows together, or tokens passed between .NET and the JavaScript library panva/jose.

The library also cannot ship as it stands. It still carries the upstream author's name, targets .NET versions ValhallaTech no longer uses, and includes helpers unrelated to tokens. Its password rules, which are worth keeping, take two separate steps to turn on, do not report invalid settings, use fixed English messages, and do not give a normal validation result for a password made only of spaces.

### 1.2 Who is affected

_Roles, systems, or teams that feel the problem. Rough scale if known._

- **Developers of ValhallaTech .NET apps and APIs.** They must apply every token rule by hand today. They are the first users of the library.
- **People who sign in to those apps.** Their accounts depend on the rules being applied correctly. They also fill in the password forms.
- **Operators who run token issuers and vaults.** They need a withdrawn key to stop working within a known time, and signing keys to stay in the vault.
- **ValhallaTech's JavaScript apps.** They exchange tokens with .NET apps, so both sides must agree on the format.
- **Fred, as maintainer.** He cannot publish the library under ValhallaTech's name or state what it supports.
- **People who report vulnerabilities.** They need a private channel to this fork's maintainer.
- **Public developers, later.** They become users if the packages reach nuget.org.

The number of apps and users is not known. It does not change the scope (NG-11).

### 1.3 Goals

_Outcomes that would mean the problem is solved. Observable, not implementation._

_Tokens_

- **G-1** — A .NET 11 app can sign and check tokens with every signing algorithm on the house list, and can encrypt and open tokens with the house encryption pair, all in 1.0.0 (R1-Q5):
  - `ES384` is the default for signing. `ES512`, `ML-DSA-65` and `ML-DSA-87` also work.
  - `ECDH-ES+A256KW` on the P-384 curve with `A256GCM` is the only encryption.
  - A token is always signed first and then encrypted.
- **G-2** — Anything not on the house list is refused, both when making a token and when checking one. No setting turns this off (R2-Q4). EdDSA is gone from the library.
- **G-3** — An app that sets no safety options gets the full house rules. This holds when code uses the library directly, and when an ASP.NET Core API turns on bearer sign-in through one setup step (R2-Q5). If something the rules need is missing, such as the expected issuer or audience, the library refuses with a clear message. It never carries on with a weaker check.
- **G-4** — An app can loosen a rule only through a short, fixed set of choices, each with its own name. There are five: `ES512`, `ML-DSA`, an outside RSA provider, private key export, and an issuer's own exact token type (R2-Q4, A-4, A-5). The last one changes which type is expected. The type check itself is never off.
- **G-5** — Every protection in the list below holds, and each has its own test that passes on Windows and on Linux.
- **G-6** — Tokens pass both ways between this library and panva/jose, for every algorithm on the house list and for encrypted tokens.
- **G-7** — An app can accept `RS256` or `PS256` tokens from outside sign-in providers, with RSA keys of 3072 bits or more. It names each provider on its own, and each is bound to its own issuer, keys and single algorithm. This is off until the app turns it on. The library never signs with either (R1-Q6, Q-12).
- **G-8** — An app can sign tokens with a key held in OpenBao, and the key never leaves the vault (R1-Q8, R2-Q1, R2-Q2).
- **G-9** — An app stops trusting a signing key within 1 hour of its issuer withdrawing it. If the issuer cannot be reached for more than 1 hour, the app rejects that issuer's tokens (R2-Q8, R3-Q1). A newly published key is accepted without restarting the app.
- **G-10** — A new signed token lasts 10 minutes when the app does not say otherwise (R3-Q2).
- **G-11** — Turning a key into a form for publishing gives public material only, for every kind of key. Private material comes out only through a named choice.

_DPoP_

- **G-12** — An ASP.NET Core API can turn on DPoP (R3-Q3, R4-Q4). Once it is on:
  - a plain bearer token is refused there;
  - a token is accepted only with a valid proof from the holder of the key that the token names;
  - a proof works once, including when the API runs as several copies.
- **G-13** — Proofs made by two independent senders, panva's `dpop` and `Duende.AccessTokenManagement`, are accepted. The documentation shows .NET callers how to use the second one (R4-Q2).

_Speed_

- **G-14** — For the same algorithm on the same machine, making or checking a token takes at most 10% longer than with Microsoft.IdentityModel alone (R2-Q7). DPoP proof checks are measured and recorded with no limit (A-1).

_Password rules (R1-Q4)_

- **G-15** — One step turns on the extended password rules, the check itself, and the form tag that shows the rules to the browser.
- **G-16** — Invalid password settings are rejected with a message that names the setting.
  - Invalid means a maximum length or a maximum repeat count of 0 or less, or a maximum length below the required length. No value means no limit.
  - Through the one-step setup, the app does not start. Through ASP.NET Identity's own two-step setup, rejection comes no later than first use.
- **G-17** — Every password a person can type, including an empty one or one made only of spaces, gives a validation result and never a server error.
- **G-18** — The default messages match the wording of ASP.NET Identity's own, and the app can replace or translate them. The error codes stay `PasswordTooLong` and `TooManyConsecutiveCharacters`.

_Release and upkeep_

- **G-19** — ValhallaTech projects on .NET 11 can install version 1.0.0 from the private feed. Package names, namespaces, author, links and icon all identify ValhallaTech, and the license notices the original author is owed are kept.
- **G-20** — Each release states, for every house algorithm, whether the library signs, checks, encrypts or decrypts with it, and on which platforms. A test in that release backs each statement.
- **G-21** — A developer can use the library from its documentation alone. Each package has a readme whose code examples are tested, every public member has a description, and the changelog lists every breaking change.
- **G-22** — At release, a clean build means that active code and security analysis found nothing. No dependency has a known High or Critical advisory. After release, new versions and advisories reach the maintainer without a manual check.
- **G-23** — Someone who finds a vulnerability is sent to a private channel that reaches this fork's maintainer, and the channel is open.

#### Protection list for G-5

_Each row needs at least one acceptance criterion. "Row" is the row in the house attack research table._

| ID | The library must | Row |
| --- | --- | --- |
| T-1 | Refuse an unsigned token, however the algorithm name is written. | 1 |
| T-2 | Refuse a token whose algorithm is not the one algorithm set for the key. That includes a keyed-hash (`HS*`) token checked against a public key. | 2 |
| T-3 | Refuse a token with an unknown or missing key ID, and use a key ID only to match a key the app already trusts. | 3 |
| T-4 | Never take a key from a token's `jwk`, `jku`, `x5u` or `x5c` header, and never make a network request because of one. The one exception is C-9. | 4 |
| T-5 | Refuse a token of the wrong type, for another audience or from another issuer. A key belongs to one issuer and never counts for another. | 5 |
| T-6 | Stop trusting a withdrawn key, as G-9 says. | 16 |
| T-7 | Publish public key material only, as G-11 says, and refuse a DPoP proof that carries private key material. | 18 |
| T-8 | Refuse an encrypted token whose sender key is on another curve or is not a valid P-384 point, before deriving any key from it. | 19 |
| T-9 | Never use the same content key and IV twice, and refuse an encrypted token that was changed in any part. | 20 |
| T-10 | Never compress a token, and refuse a compressed encrypted token without expanding it. | 21 |
| T-11 | Refuse password-based key wrapping (PBES2) without doing the work the token asks for. | 22 |
| T-12 | Return no claim from an encrypted token unless it holds a signed token that passes every check. | 23 |
| T-13 | Refuse `RSA1_5` and every other key wrap that is not on the house list. Give the same error for every decryption failure. | 24 |
| T-14 | Refuse a token written in JSON form. | 25 |
| T-15 | Offer no way to use a password or other text as a signing key. | 26 |
| T-16 | With DPoP on, refuse a missing or reused proof, and a proof made for another method, address, token or key. Never treat a token's or proof's text as its unique identity. | 6 |

Rows 1 to 5, 16 and 18 to 26 are the ones a library can stop. Row 6 joined them when DPoP came into scope (R3-Q3). Row 17, the limit on key requests, is also in scope (A-6). The other rows are NG-9.

### 1.4 Non-goals

_Explicitly out of scope for this feature. Each with a one-line reason._

- **NG-1** — Any algorithm outside the house list, including post-quantum encryption. Fred limited the library to the list, and no registered JOSE algorithm offers post-quantum public-key encryption yet (house algorithm rules).
- **NG-2** — EdDSA in any form, including checking old EdDSA tokens. Fred: "Remove EdDSA."
- **NG-3** — Making or reading `A256CBC-HS512` tokens. No deployed app holds any (R1-Q7).
- **NG-4** — A cancelled-token list, refresh tokens or a sign-in server. Of the extra token features offered, only DPoP is in (R3-Q3).
- **NG-5** — Opening encrypted tokens with a key held in a vault, and any vault other than OpenBao. Vault support is for signing only (R2-Q1, R2-Q2).
- **NG-6** — Making DPoP proofs for .NET callers. They use Duende's free package, which is tested against and documented but not bundled (R4-Q2).
- **NG-7** — The Base16, Base62, byte array and stream helpers. They are removed (R1-Q3).
- **NG-8** — A sample app. The current one is removed, and a later spec can bring back a new one (R2-Q3).
- **NG-9** — Attacks that only an app or sign-in server can stop: rows 7 to 15 of the house attack research. They cover certificate-bound tokens, refresh tokens, logout, browser token storage, script injection, session cookies and cross-site requests.
- **NG-10** — Publishing to nuget.org. The private feed comes first (earlier spec C-4).
- **NG-11** — Work shaped by repositories outside this one, or help moving from the upstream packages beyond the changelog. Fred ruled both out (earlier spec AM-3, AM-4).
- **NG-12** — .NET versions other than 11 (earlier spec AM-3), and staying mergeable with upstream (earlier spec R2-Q4).
- **NG-13** — The rest of the earlier spec: the automatic check for breaking API changes, formatting checks and a faster password check. They wait for a later spec so that 1.0.0 comes sooner (R1-Q2).

### 1.5 Constraints

_Fixed facts the solution must live within: regulatory, platform, timeline, data,
existing-system, organizational. Mark each `hard` or `soft`._

| ID | Constraint | Type | Source |
| --- | --- | --- | --- |
| C-1 | The house algorithm rules decide which algorithms are allowed. Their `A256CBC-HS512` entry does not apply here. | hard | Fred, feature request ("Cover the house algorithm list only"); R1-Q7 |
| C-2 | The library is built on Microsoft.IdentityModel. | hard | Fred, feature request |
| C-3 | The Identity Expert builds the token code. | hard | Fred, feature request |
| C-4 | This spec replaces the earlier spec, whose file is deleted. | hard | Fred, feature request; R3-Q5 |
| C-5 | Core checks, such as the algorithm list, can never be turned off. | hard | Fred, R2-Q4, as the option described it |
| C-6 | Key agreement runs on P-384 only. A key has exactly one algorithm and one issuer. | hard | House algorithm rules |
| C-7 | RSA keys from an outside provider are at least 3072 bits. | hard | House algorithm rules; R1-Q6 |
| C-8 | `ML-DSA` is refused with a clear error where the platform does not support it. | hard | House algorithm rules (refusal); coordinating session, 2026-12-24 (clear error) |
| C-9 | The key in a DPoP proof's `jwk` header may be used for that proof only, and it counts only if the access token, signed by the trusted issuer, names the same key. The ban stays for every other token. | hard | Fred, R4-Q3 |
| C-10 | DPoP is off until an API turns it on. | hard | Fred, R4-Q4 |
| C-11 | An API with DPoP on must either supply a record of used proofs that all its copies share, or state that it runs as one copy. Otherwise it does not start. | hard | Fred, R4-Q5 |
| C-12 | The API-side DPoP proof check is `Microsoft.IdentityModel.Dpop`. The library writes only what that package does not do: the API sign-in part, the record of used proofs and a stricter age check. Nobody copies or reads the source of `Duende.AspNetCore.Authentication.JwtBearer` for this work, and the library does not use it. | hard | Fred, G2-D1 (proof check); coordinating session's instruction, 2026-12-24 (source not read) |
| C-13 | OpenBao is version 2.7.4 or later. | hard | House vault rules |
| C-14 | OpenBao can sign with P-384, P-521, `ML-DSA-65` and `ML-DSA-87` keys. It cannot open house-encrypted tokens. It has no official .NET client. | hard | OpenBao source at commit `88ea577a14fb`, read 2026-12-24 by the coordinating session |
| C-15 | The app supplies its own decryption key, which is in the app's memory while it runs. | hard | Fred, R2-Q2, as the option described it |
| C-16 | .NET 11 is the only target, and all code is C# 15. | hard | Fred, earlier spec AM-1 and AM-3 |
| C-17 | Apps run on .NET 11.0.1 or later. | hard | House attack research |
| C-18 | Tests run in CI on both Windows and Linux. | hard | Fred, R2-Q6 |
| C-19 | Work is test-first, at acceptance and unit level. Line coverage is at least 80%. | hard | Fred, earlier spec GP-3 and R4-Q3 |
| C-20 | 1.0.0 is published only when tests pass on both systems, the Security Reviewer has approved the whole release, and Fred has then said yes. | hard | Fred, R3-Q4 |
| C-21 | The first release is 1.0.0. The package ID prefix is `ValhallaTech.Security.IdentityModel`, and namespaces match. | hard | Fred, earlier spec R3-Q1, R3-Q2 and R4-Q2 |
| C-22 | The private feed is GitHub Packages under IronSloth. The canonical repository is `IronSloth/IdentityModel-Supa`. | hard | Fred, earlier spec GP-10 and GP-7 |
| C-23 | Vulnerabilities are reported through GitHub private vulnerability reporting. Only Fred can turn that setting on. | hard | Fred, earlier spec R3-Q3 and GP-7 |
| C-24 | Each package carries the license text, changed upstream files say they were changed, and the original notices stay. | hard | `LICENSE` (Apache-2.0) §4 |
| C-25 | Every direct dependency is at its latest stable version at release, under an OSI-approved license. | hard | Fred, earlier spec GP-1 (versions); earlier spec R-16 (licenses) |
| C-26 | The package icon is the ValhallaTech logo, which Fred supplies. | hard | Fred, earlier spec GP-9 |
| C-27 | jQuery is never used. | hard | Fred, earlier spec GP-8 |
| C-28 | When pillars conflict, the higher one wins: security, performance, UX, scalability. | hard | Fred, earlier spec AM-5 |
| C-29 | There is no release date. 1.0.0 ships when C-20 is met. | hard | Fred, earlier spec AM-2; R3-Q4 |
| C-30 | Process stays in proportion to a small library. | soft | Fred, earlier spec C-17 |
| C-31 | The requirements report behind this work is not committed to this public repository. | hard | Fred, R3-Q6 |

_The one command that runs the repo's whole test suite. A spec-driven Workflow script copies it
byte for byte as its full test command._

- **Full test command:** `dotnet test -c Release`

### 1.6 Open questions

_Anything that would change the shape of the work. Mark `blocking` if the PRD cannot
be written without an answer._

All are answered. One fact is still to be found: which CI system supports `ML-DSA` (Q-2, Architect).

| ID | Question | Blocking? | Owner | Answer |
| --- | --- | --- | --- | --- |
| Q-1 | What does the 10% speed limit compare against where Microsoft.IdentityModel has no equivalent? It does not create `A256GCM` tokens, sign through a vault, or do the sign-in and reused-proof parts of a DPoP check. (R2-Q7; A-1) | no | Fred / PM | As assumed, Fred, Gate 1, 2026-12-24. Those paths, DPoP proof checks included, are measured and recorded with no limit. |
| Q-2 | Do the Windows machines used in CI support `ML-DSA`? If not, does a test of the clear refusal there, plus a full test on Linux, satisfy both R1-Q5 and R2-Q6? (A-2) | no | Architect / Fred | As assumed, Fred, Gate 1, 2026-12-24. A clear refusal tested on a CI system without `ML-DSA`, plus the full test on the other, is enough. The Architect finds out which system supports it. |
| Q-3 | How much clock difference between machines should the library allow when it checks a token's times? With 10-minute tokens, Microsoft.IdentityModel's default of 5 minutes adds half the lifetime again. (R3-Q2; A-3) | no | Fred | As assumed, Fred, Gate 1, 2026-12-24 |
| Q-4 | What should an app do with an issuer whose access tokens do not carry the type `at+jwt`? Some outside providers may not send it. (A-4) | no | Fred | As assumed, Fred, Gate 1, 2026-12-24 |
| Q-5 | Is `ML-DSA` one of the named choices of G-4, as `ES512` is, or can an app pick it freely? The house rules allow it only where every checker supports it. (A-5) | no | Fred | As assumed, Fred, Gate 1, 2026-12-24 |
| Q-6 | Should the library also limit how often tokens with unknown key IDs can cause a new request to the issuer? The house attack research (row 17) sets that limit, and G-9 makes the library responsible for how often keys are refreshed. (A-6) | no | Fred | As assumed, Fred, Gate 1, 2026-12-24 |
| Q-7 | Which algorithms may sign a DPoP proof? Senders outside ValhallaTech may use one that is not on the house list. (A-7) | no | Fred | `ES384`, and `ES512` with its named choice. Any other proof is refused, `ML-DSA` included. Fred, G2-D1, 2026-12-24, which narrows his Gate 1 answer. |
| Q-8 | How old may a DPoP proof be, and must an API be able to require its own one-time value (nonce) in the proof? (A-8) | no | PM | As assumed, Fred, Gate 1, 2026-12-24. 60 seconds and no nonce, set by the PM and accepted. |
| Q-9 | Is there a longest lifetime that an app may give a token? R3-Q2 sets only the default. (A-9) | no | Fred | As assumed, Fred, Gate 1, 2026-12-24 |
| Q-10 | With DPoP off, what should an API do with a token that names a holder's key? | no | Fred | Not specified, as §2.6 says. Fred, Gate 1, 2026-12-24 |
| Q-11 | Must a one-copy API still know the proofs it accepted before a restart? | no | Fred | No, as §2.6 says. Fred, Gate 1, 2026-12-24 |
| Q-12 | May an app name more than one outside sign-in provider? | no | Fred | Yes, as §2.6 and G-7 say. Fred, Gate 1, 2026-12-24 |

### 1.7 Assumptions

_What is being taken as true in the absence of an answer, and what breaks if it's wrong._

**Decided.** A-1 to A-9 are now decisions, not assumptions (Fred, Gate 1, 2026-12-24).

- **A-1** — The 10% limit applies wherever Microsoft.IdentityModel can do the same operation with the same algorithm. Elsewhere, speed is measured and recorded with no limit. That includes DPoP proof checks: the library runs Microsoft's own checker there, plus sign-in and reused-proof work that Microsoft has no equivalent for (Q-1).
- **A-2** — `ML-DSA` is fully tested on a CI system that supports it, and its clear refusal is tested on one that does not (Q-2). Not yet checked: that at least one of the two systems supports both sizes. → If neither does, R1-Q5 or R2-Q6 has to give.
- **A-3** — The allowed clock difference is 60 seconds, the figure in the house attack research (Q-3).
- **A-4** — The type check is never off. For an issuer that sends another type, the app names the exact type it expects, which is one of the named choices in G-4 (Q-4).
- **A-5** — `ML-DSA` needs a named choice, as `ES512` does (Q-5).
- **A-6** — The library limits requests caused by unknown key IDs to 1 in 5 minutes for each issuer, the figure in the house attack research (Q-6).
- **A-7** — DPoP proofs may use `ES384`, and `ES512` with its named choice. `ML-DSA` proofs are refused, and so is any other proof (Q-7, changed by G2-D1).
- **A-8** — A DPoP proof may be at most 60 seconds old or ahead, and 1.0.0 has no API-issued one-time value (Q-8).
- **A-9** — There is no longest lifetime. A lifetime the app states is used as it is (Q-9).

**Still assumed.**

- **A-10** — The 1-hour rule in G-9 covers keys an app gets from its issuer's published key set. Keys an app is given directly are the app's to withdraw. → If false, G-9 needs a way to withdraw those keys too.
- **A-11** — The OpenBao release used in testing can do everything C-14 records. That was read from the main branch, not from a release. → If false, `ML-DSA` signing through the vault waits for a later OpenBao release.
- **A-12** — "Only what 1.0.0 needs" (R1-Q2) means the parts of the earlier spec's 1.0.0 scope that are not about EdDSA, encoders or the sample. Three of its later items also join: spaces-only passwords (R1-Q4), the readmes (R1-Q2) and the coverage check (C-19). One item is out: proof by measurement of the password check's speed (CUT-1, accepted by Fred, Gate 1, 2026-12-24). → If false, 1.0.0 gains or loses small items, and the token work does not change.
- **A-13** — macOS is neither tested nor promised. R2-Q6 names only Windows and Linux. → If false, CI and the support statement (G-20) need a third system.
- **A-14** — What has not been tried yet works as documented: anything on Linux, `ES512` and `ML-DSA-87` in .NET, and any exchange with panva/jose, `ML-DSA` included. In .NET, only `ES384`, `ML-DSA-65` and P-384 key wrap have been run, on Windows. In the JavaScript runtime used for tests, Node 26.15.1 on Windows made `ML-DSA-65` and `ML-DSA-87` keys and signatures through WebCrypto (3,309 and 4,627 bytes). That has not been tried on Linux or through panva/jose *(all runs by the coordinating session, 2026-12-24)*. → If false, the algorithm concerned holds 1.0.0 back or needs a decision from Fred.
- **A-15** — The latest stable version of every direct dependency works on .NET 11 and with the others. → If false, C-25 needs an exception from Fred.

### 1.8 Grilling record
_Written by the Analyst, verbatim from /spec Stage 0. Decision IDs are cited as sources elsewhere in the spec._

| ID | Question | Answer | Recommendation |
|---|---|---|---|
| R1-Q1 | What short name should the new spec use? | house-jose-library (Recommended) | took |
| R1-Q2 | How much of the old spec's non-token work (rename, packaging, build checks, password fixes, sample app, docs) should the new spec carry? | Only what 1.0.0 needs (Recommended) | took |
| R1-Q3 | What should happen to the old Base16, Base62, byte array and stream helpers? | Remove them (Recommended) | took |
| R1-Q4 | What should happen to the extended password rules and their form tag helper? | Keep and fix them (Recommended) | took |
| R1-Q5 | Which house algorithms must work in the first release, 1.0.0? | The whole house list (Recommended) | took |
| R1-Q6 | Should the library accept RS256 and PS256 tokens from outside sign-in providers, which the house list allows for checking only? | Yes, off until turned on (Recommended) | took |
| R1-Q7 | Does any deployed app already hold tokens encrypted with A256CBC-HS512, the older .NET stopgap? | No, skip it | none offered |
| R1-Q8 | What should 1.0.0 do about signing keys kept in a separate vault such as OpenBao? | Support it in 1.0.0 | overrode |
| R2-Q1 | Which vault servers must 1.0.0 be tested against and support? | OpenBao only (Recommended) | took |
| R2-Q2 | Since OpenBao can sign but can't open house-encrypted tokens, is signing-only vault support enough for 1.0.0? | Yes, signing only (Recommended) | took |
| R2-Q3 | What should happen to the sample app, which uses jQuery and won't build once the old token code is removed? | Remove it for now (Recommended) | took |
| R2-Q4 | How far may an app loosen the library's safety checks? | A few named choices only (Recommended) | took |
| R2-Q5 | Where must the safe defaults apply? | Direct use and ASP.NET Core APIs (Recommended) | took |
| R2-Q6 | Where should the Windows and Linux tests run, given that CI is Ubuntu only today? | Both in CI (Recommended) | took |
| R2-Q7 | What speed must the library meet? | Within 10% of Microsoft's (Recommended) | took |
| R2-Q8 | How soon must an app stop trusting a signing key that its token issuer has withdrawn? | Within 1 hour (Recommended) | took |
| R3-Q1 | If a token issuer can't be reached for more than that 1 hour, what should an app do with its tokens? | Reject them (Recommended) | took |
| R3-Q2 | How long should a new signed token last when the app doesn't say? | 10 minutes (Recommended) | took |
| R3-Q3 | Should 1.0.0 include any of the token features beyond signing, encrypting and checking? | "I believe panva and Duende have DPoP libraries. So, whichever one works best." | overrode |
| R3-Q4 | What must happen before 1.0.0 is published to the private feed? | All checks, then my yes (Recommended) | took |
| R3-Q5 | What should happen to the old spec file, net10-four-pillar-hardening.md? | Delete it | overrode |
| R3-Q6 | Should the requirements report, identitymodel-supa-requirements.md, be committed to this public repo? | No, keep it out (Recommended) | took |
| R4-Q1 | How should ASP.NET Core APIs get their DPoP checking? | "If you think we can handle building one from scratch, then I guess that is what we'll do." | took |
| R4-Q2 | How should .NET apps that call those APIs create their DPoP proofs? | Use Duende's free package (Recommended) | took |
| R4-Q3 | DPoP proofs carry the sender's public key in the jwk header, which your house rule bans, so may the library use that key for DPoP proofs only? | Yes, for proofs only (Recommended) | took |
| R4-Q4 | Should an API require DPoP by default? | Off until the API turns it on (Recommended) | took |
| R4-Q5 | When an API runs as several copies, how should it catch a DPoP proof that is used twice? | Make the app choose (Recommended) | took |

#### Deferred to Technical Plan
_Solution-space questions raised during grilling and not asked. The Architect resolves each in §3 or raises it at Gate 2._
- D-1: How the code is split into packages, including whether vault signing and DPoP get their own packages.
- D-2: How to create A256GCM tokens on top of Microsoft.IdentityModel, which refuses to create them.
- D-3: How the library handles Microsoft.IdentityModel's process-wide ECDH-ES switch (`Switch.Microsoft.IdentityModel.UseRfcDefinitionOfEpkAndKid`): turn it on, require it, or avoid depending on it.
- D-4: What the one-step ASP.NET Core setup and the direct-use API look like.
- D-5: Which client talks to OpenBao, and how the app signs in to it.
- D-6: What form the named opt-in choices take.
- D-7: Which shared-cache interface DPoP replay checking uses.
- D-8: Which tool measures the 10% speed limit, and how noise is handled.
- D-9: How the panva/jose and panva/dpop tests run as part of the test suite.
- D-10: How the OpenBao tests run on Windows in CI.
- D-11: How the 1-hour limit on withdrawn keys is met.
- D-12: What form the per-release algorithm support statement takes.
- D-13: Which design decisions of the old spec (build layout, feed, release workflow, coverage gate, dependency updates) are reused.

#### Decisions after grilling
_Fred's later decisions, added after Stage 0. They are not part of the log above, which stays as recorded._

| ID | Question | Answer | Date |
|---|---|---|---|
| G2-D1 | Should our library use Microsoft's free, MIT-licensed DPoP checker, which I missed when I asked you before, instead of building one from scratch? | Use Microsoft's (Recommended) | 2026-12-24, Gate 2 pre-review |

G2-D1 replaces the "from scratch" half of R4-Q1.

- **What the option said:** there is less security code to write and maintain, and the checker is from the same family the library is built on. The library adds the API sign-in part, the reused-proof record and a stricter age check. DPoP proofs can't use `ML-DSA`, and neither free sender in the tests supports the house `ML-DSA` sizes.
- **Facts, 2026-12-24, from the coordinating session:** `Microsoft.IdentityModel.Dpop` is on NuGet, stable, in versions 8.18.0 to 8.26.0, under the MIT license. It takes an allowlist of algorithms and handles EC and RSA proof keys, not `ML-DSA` *(source read at dev commit `5441bd5b2272`)*. panva's `dpop` offers `ML-DSA-44` only. `Duende.AccessTokenManagement` makes EC and RSA proofs only.

---

## 2. PRD

<!-- OWNER: Product Manager. No other agent may edit this section. -->

**Status:** ✅ complete

### 2.1 Summary

_Two or three sentences: what gets built, for whom, and what changes for them._

ValhallaTech releases version 1.0.0 of a .NET 11 library that makes and checks tokens by the house rules, for developers of ValhallaTech apps and APIs. An app names its issuer and audience and gets every rule. It can loosen a rule only through a short list of named choices. The release also adds signing through OpenBao, DPoP for APIs and the repaired password rules, under ValhallaTech's own package names on the private feed.

### 2.2 Requirements

_Each requirement traces to a goal from §1.3. `MUST` / `SHOULD` / `MAY`._

_**Settled by** names the answers in §2.6 and §1.7 that fix the wording. "Name set in §3" means the Architect chooses the public name. The behavior is fixed here._

| ID | Requirement | Priority | Satisfies | Settled by |
| --- | --- | --- | --- | --- |
| R-1 | The library signs and checks tokens with `ES384`, `ES512`, `ML-DSA-65` and `ML-DSA-87`. `ES384` is used when the app names none. Every signed token carries the key ID of its key. | MUST | G-1 | — |
| R-2 | The library makes and opens encrypted tokens with `ECDH-ES+A256KW` on P-384 and `A256GCM`, and with nothing else. It always signs first and then encrypts. | MUST | G-1 | — |
| R-3 | Any algorithm that is not on the house list is refused, both when making and when checking a token. An unsigned token is always refused. EdDSA is gone from the library. | MUST | G-2, G-5 (T-1, T-2) | — |
| R-4 | An app that sets no safety options gets every house rule, in direct use and through one setup step for an ASP.NET Core API. If the expected issuer or audience is missing, the library refuses with an error that names it. | MUST | G-3 | — |
| R-5 | An app can loosen a rule only through a fixed set of named choices. They are `ES512`, `ML-DSA`, each outside RSA provider, private key export and an issuer's own exact token type. Core checks can never be turned off, and the type check itself is never off (R-10). | MUST | G-4, G-2 | Q-4, A-4, Q-5, A-5 |
| R-6 | Each key has exactly one algorithm and one issuer, and counts for no other. Key agreement keys are on P-384 only. | MUST | G-2, G-5 (T-2, T-5) | — |
| R-7 | Where the platform does not support `ML-DSA`, the library refuses it with a clear error. | MUST | G-1 (C-8) | Q-2, A-2 |
| R-8 | A new signed token lasts 10 minutes unless the app states another lifetime. A stated lifetime is used as it is. | MUST | G-10 | Q-9, A-9 |
| R-9 | A token is refused before its start time, after its expiry time, or when it has no expiry time. The allowed clock difference is 60 seconds. | MUST | G-3 | Q-3, A-3 |
| R-10 | A token of the wrong type, for another audience or from another issuer is refused. The type check is never off. For an issuer that sends another type, the app names the exact type it expects. | MUST | G-3, G-5 (T-5) | Q-4, A-4 |
| R-11 | A key ID only selects a key that the app already trusts for that issuer. A key, or an address of a key, inside a token is never used and never causes a network request. The one exception is C-9. | MUST | G-5 (T-3, T-4) | — |
| R-12 | A token in JSON form is refused. Any malformed input is refused in the normal way and never causes a server error. | MUST | G-5 (T-14) | — |
| R-13 | An encrypted token is refused when its sender key is not a valid P-384 point, when any part was changed, when it is compressed, when its key wrap or content encryption is off the list, or when it does not hold a signed token that passes every check. No content key and IV pair is ever used twice. Every decryption failure gives the same error. | MUST | G-5 (T-8 to T-13) | — |
| R-14 | The library offers no way to use a password or other text as a signing key. | MUST | G-5 (T-15) | — |
| R-15 | Turning any kind of key into a form for publishing gives public material only. Private material comes out only through a named choice. | MUST | G-11, G-5 (T-7) | — |
| R-16 | Tokens pass both ways between the library and panva/jose, for every house algorithm and for encrypted tokens. | MUST | G-6 | — |
| R-17 | An app can accept `RS256` or `PS256` tokens from outside sign-in providers, with RSA keys of at least 3072 bits. The app names each provider on its own, and each is bound to its own issuer, its own keys and a single algorithm. This is off until the app turns it on. The library never signs with either. | MUST | G-7 | Q-12 |
| R-18 | An app can sign tokens with a P-384, P-521, `ML-DSA-65` or `ML-DSA-87` key held in OpenBao 2.7.4 or later, and the key never leaves the vault. | MUST | G-8 | — |
| R-19 | An app stops trusting a signing key within 1 hour of its issuer withdrawing it. When an issuer cannot be read, its last keys stay trusted for 1 hour from the last successful read. After that its tokens are refused until it can be read again. This covers keys read from an issuer's published key set (A-10). | MUST | G-9, G-5 (T-6) | — |
| R-20 | A newly published key is accepted without restarting the app. | MUST | G-9 | — |
| R-21 | Tokens with unknown key IDs cause at most 1 extra read of an issuer's keys in any 5 minutes. | MUST | G-9 | Q-6, A-6 |
| R-22 | DPoP (RFC 9449) is off until an API turns it on. Once it is on, that API refuses every plain bearer token. | MUST | G-12, G-5 (T-16) | Q-10 |
| R-23 | With DPoP on, a token is accepted only with a valid proof from the holder of the key that the token names. The proof must match the method, the address and the token, and be at most 60 seconds old. The key in a proof's `jwk` header is used for that proof only. The proof check is `Microsoft.IdentityModel.Dpop`, and the library writes only what that package does not do (C-12). | MUST | G-12, G-5 (T-16) | Q-7, A-7, Q-8, A-8 |
| R-24 | A proof works once, including when the API runs as several copies. An API with DPoP on must either supply a record of used proofs that all its copies share, or state that it runs as one copy. Otherwise it does not start. | MUST | G-12, G-5 (T-16) | Q-11 |
| R-25 | Proofs made by panva's `dpop` and by `Duende.AccessTokenManagement` are accepted. The documentation shows .NET callers how to use the second one. | MUST | G-13 | — |
| R-26 | For the same algorithm on the same machine, making or checking a token takes at most 10% longer than with Microsoft.IdentityModel alone. Where it has no equivalent, speed is measured and recorded with no limit. | MUST | G-14 | Q-1, A-1 |
| R-27 | One setup step turns on the extended password rules, the check itself, and the form tag that shows the rules to the browser. | MUST | G-15 | — |
| R-28 | Invalid password settings are rejected with a message that names the setting. Invalid means a maximum length or maximum repeat count of 0 or less, or a maximum length below the required length. No value means no limit. Through the one step, the app does not start. Through ASP.NET Identity's own two steps, rejection comes no later than first use. | MUST | G-16 | — |
| R-29 | Every password a person can type gives a validation result and never a server error. That includes an empty one and one made only of spaces. | MUST | G-17 | — |
| R-30 | The default password messages match the wording style of ASP.NET Identity's own. The app can replace or translate them. The codes stay `PasswordTooLong` and `TooManyConsecutiveCharacters`. | MUST | G-18 | — |
| R-31 | Every package is version 1.0.0. Its ID and namespaces start with `ValhallaTech.Security.IdentityModel`. Its author, links and icon identify ValhallaTech. The icon is the logo Fred supplies. | MUST | G-19 | — |
| R-32 | Each package carries the Apache-2.0 license text and the original copyright notice. Each source file that comes from upstream says that it was changed. | MUST | G-19 (C-24) | — |
| R-33 | A .NET 11 project can install 1.0.0 from the private feed, GitHub Packages under IronSloth, and use it. | MUST | G-19 | — |
| R-34 | 1.0.0 is published only after all tests pass on Windows and Linux, the Security Reviewer has approved the whole release, and Fred has then said yes. | MUST | G-19 (C-20) | — |
| R-35 | Every project targets .NET 11 only and is written in C# 15. Tests run on .NET 11.0.1 or later. The packages build on Microsoft.IdentityModel. | MUST | G-19 (C-2, C-16, C-17) | — |
| R-36 | All tests run in CI on both Windows and Linux. Every protection in the T list has its own test that passes on both. | MUST | G-5 (C-18) | Q-2, A-2 |
| R-37 | The Base16, Base62, byte array and stream helpers, the sample app, all jQuery and the earlier spec file are removed. The repository never contains the requirements report behind this work. No project uses `Duende.AspNetCore.Authentication.JwtBearer`. | MUST | G-2, G-19 (NG-7, NG-8, C-4, C-12, C-27, C-31) | — |
| R-38 | Each release states, for every house algorithm, whether the library signs, checks, encrypts or decrypts with it, and on which platforms. A test in that release backs each statement. | MUST | G-20 | — |
| R-39 | Each package has its own readme, and every code example in it is tested. | MUST | G-21 | — |
| R-40 | Every public member has a description and says which values may be null. Passing null where it is not allowed gives an argument error that names the parameter. | MUST | G-21 (A-12) | — |
| R-41 | The changelog lists every breaking change in 1.0.0. | MUST | G-21 | — |
| R-42 | A Release build runs active code and security analysis with nothing silenced for the whole project, and reports 0 warnings. | MUST | G-22 | — |
| R-43 | At release, no dependency has a known High or Critical advisory or is deprecated. Every direct dependency is at its latest stable version, under an OSI-approved license. | MUST | G-22 (C-25) | — |
| R-44 | After release, new dependency versions and advisories reach the maintainer without a manual check. | MUST | G-22 | — |
| R-45 | Someone who finds a vulnerability is sent to GitHub private vulnerability reporting on `IronSloth/IdentityModel-Supa`, and it is turned on. Only Fred can turn it on. | MUST | G-23 | — |
| R-46 | Work is test-first at acceptance and unit level. Line coverage is at least 80% for each package. | MUST | G-5, G-20 (C-19) | — |

**Rules with no criterion.** C-3 (who builds the token code), C-28 (pillar order), C-29 (no release date), C-30 (process in proportion) and the "nobody reads the source" half of C-12 bind how the work is done. They leave nothing in the product that a test can observe. They still apply to §3.

#### Non-functional requirements

_Each of the four categories appears exactly once. A row either has a threshold, how it is
measured and the planned evidence, with `—` in the last cell, or is not applicable, with its
reason in the last cell and `—` in the other three. A category the Brief gives no basis for is
declared not applicable, not invented. Several thresholds for one category share its Threshold
cell, separated by `;`. Every threshold is verified by an AC whose `Verifies` line names the
`NFR-` ID and whose `Assertion` checks the value._

| ID | Category | Threshold | How measured | Planned evidence | Not applicable because |
| --- | --- | --- | --- | --- | --- |
| NFR-1 | performance | Mean time ≤ 1.10 times that of Microsoft.IdentityModel alone, for each of the 11 operations in AC-47 | Both sides measured in the same run, on the same machine, with the same keys and claims | The speed report kept with the release evidence (AC-47) | — |
| NFR-2 | security | 0 tokens accepted with an algorithm off the house list; ≤ 60 seconds of clock difference allowed; ≥ 3072 bits for an outside RSA key; ≤ 60 minutes of trust in a withdrawn key; ≤ 1 extra key read in 5 minutes caused by unknown key IDs; ≤ 60 seconds of age for a DPoP proof; 0 High or Critical advisories at release | Automated tests with a controlled clock and a test issuer, on Windows and Linux; the advisory audit for the last one | Test results for AC-5, AC-11, AC-29, AC-34, AC-37, AC-39 and AC-41; audit output for AC-64 | — |
| NFR-3 | capacity | Exactly 1 acceptance per proof when 2 copies of an API receive it at the same moment. §1 gives no load or volume figure, so none is set. | 100 proofs, each sent to both copies at once | Test results for AC-43 | — |
| NFR-4 | availability | 0 valid tokens refused up to 59 minutes after the last successful read of an issuer's keys; 0 accepted from 61 minutes. §1 gives no uptime figure, so none is set. | A test issuer that stops answering, and a controlled clock | Test results for AC-35 | — |

### 2.3 Acceptance criteria

_Ground truth for evaluating execution agents. Every AC is written to be assertable._

**Words used in every criterion**

- **Both systems.** Every `unit` and `integration` test runs on Windows and on Linux, and passes only if it passes on both. Criteria for the T list say so again. `ML-DSA` rows follow A-2: they run in full where the machine supports `ML-DSA`, and AC-3 covers the rest.
- **Table rows.** Each row is its own named test case. One failing row fails the criterion and is named in the results. Each acceptance test carries its AC ID, and its T ID where it has one (form set in §3).
- **Names.** "Name set in §3" means the Architect chooses the public name. The behavior is fixed here.
- **Test clock.** Time is controlled by the test. When the clock moves, background work due in that time also runs.
- **The test issuer** is `https://issuer.test`. It publishes a key set with one P-384 signing key, `k1`, for `ES384`.
- **The test API** is an ASP.NET Core API at `https://api.test`, hosted in the test process. It uses the one setup step with issuer `https://issuer.test` and audience `https://api.test`, and nothing else. `GET /me` needs sign-in and returns 200 with the token's `sub`.
- **The good token** has `alg` `ES384`, `kid` `k1`, `typ` `at+jwt`, `iss` `https://issuer.test`, `aud` `https://api.test`, `sub` `user-1`, `iat` now and `exp` 600 seconds later. Every table also sends it as a control, and it must be accepted. That shows a refusal comes from the row and not from a broken setup.
- **Both routes.** The row is checked through the test API and through direct use of the library.
- **Refused.** Through the API: status 401, the endpoint's code does not run, and the body holds no claim. In direct use: the check reports failure and gives the caller no claim. A status of 500 is never a refusal.
- **Clear error.** Making a token or starting an app fails with an error whose message contains the listed words. No token is returned, and the app does not start.

_Making and checking signed tokens_

#### AC-1 — Every house signing algorithm works

- **Verifies:** R-1
- **Security or auth:** yes
- **Given** a key of each kind below, and the named choices of AC-2 made for the last three rows
- **When** a token with `sub` `user-1` is made with that key, and then checked with its public key by both routes
- **Then** the header names the algorithm and the check accepts the token

  | Key | App names an algorithm? | `alg` | Signature length |
  | --- | --- | --- | --- |
  | P-384 | no | `ES384` | 96 bytes |
  | P-521 | `ES512` | `ES512` | 132 bytes |
  | ML-DSA-65 | `ML-DSA-65` | `ML-DSA-65` | 3,309 bytes |
  | ML-DSA-87 | `ML-DSA-87` | `ML-DSA-87` | 4,627 bytes |

- **Assertion:** for each row, header `alg` and the decoded signature length equal the table, header `kid` equals the key's ID and is not empty, header `typ` == `at+jwt` when the app states no type, and the check returns `sub` == `user-1`.
- **Executable as:** integration

#### AC-2 — ES512 and ML-DSA need their named choice

- **Verifies:** R-5
- **Security or auth:** yes
- **Given** an app that has made no named choice, and an issuer key set that also holds a P-521, an ML-DSA-65 and an ML-DSA-87 key
- **When** the app makes a token with each of those keys, and checks a valid token signed with each by both routes
- **Then** making gives a clear error that contains the algorithm name, and checking refuses the token
- **Assertion:** 3 of 3 attempts to make fail with a message containing `ES512`, `ML-DSA-65` or `ML-DSA-87`. 3 of 3 checks are refused on each route. After the matching named choice (names set in §3), the same 3 tokens are accepted.
- **Executable as:** integration

#### AC-3 — ML-DSA is refused clearly where the platform lacks it

- **Verifies:** R-7
- **Security or auth:** yes
- **Given** the `ML-DSA` choice is made, on a platform that reports no `ML-DSA` support. If every CI machine supports it, the test turns the support report off through the seam set in §3.
- **When** an app makes a token with ML-DSA-65 and with ML-DSA-87, and checks a token signed with each
- **Then** making gives a clear error, and checking refuses the token
- **Assertion:** each making error contains the algorithm name and `not supported`. Each check is refused. No token is made with another algorithm instead.
- **Executable as:** integration

#### AC-4 — Making a token refuses everything off the list

- **Verifies:** R-2, R-3, R-6, R-17
- **Security or auth:** yes
- **Given** every public way to make a token, with all named choices made
- **When** each value below is asked for, with a key of the matching kind
- **Then** no token is made

  | Group | Values |
  | --- | --- |
  | Signing | `none`, `ES256`, `ES256K`, `EdDSA`, `Ed25519`, `Ed448`, `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ML-DSA-44` |
  | Key wrap | `RSA1_5`, `RSA-OAEP`, `RSA-OAEP-256`, `dir`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `A128KW`, `A256KW`, `A256GCMKW`, `PBES2-HS512+A256KW` |
  | Content encryption | `A128GCM`, `A192GCM`, `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` |
  | Recipient key | P-256, P-521, X25519 |
  | Missing part | encrypting with no signing key; no key at all |

- **Assertion:** for each value, the call fails with a clear error that contains the value or the missing part, or §3 shows that no public member can express it. Tokens made == 0.
- **Executable as:** unit

#### AC-5 — Checking refuses unsigned and off-list tokens (T-1, T-2)

- **Verifies:** R-3, NFR-2
- **Security or auth:** yes
- **Given** the good token's claims. For rows with a key pair, the token is correctly signed and its public key is in the test issuer's key set.
- **When** each token below is checked by both routes, with all named choices made except the outside provider
- **Then** it is refused

  | Covers | Tokens |
  | --- | --- |
  | T-1 | `alg` `none`, `None`, `NONE` and `noNE`, each with an empty signature; `none` with `k1`'s signature; no `alg`; `alg` `""` |
  | T-2 | `HS256`, `HS384` and `HS512`, each keyed with `k1`'s public key as PEM text, as DER bytes and as JWK JSON bytes (9 tokens) |
  | Off the list | `ES256`, `ES256K`, `EdDSA`, `Ed25519`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ML-DSA-44`; `es384` in lowercase, signed by `k1` |

- **Assertion:** tokens accepted with an algorithm off the house list == 0, on each route, on Windows and on Linux. The off-list keys in the key set do not stop the good token from being accepted.
- **Executable as:** integration

#### AC-6 — A key counts for one algorithm only (T-2)

- **Verifies:** R-6
- **Security or auth:** yes
- **Given** all named choices made
- **When** each token below is checked by both routes
- **Then** it is refused

  | Key in the issuer's key set | Token |
  | --- | --- |
  | `k1`, P-384 | header `ES512`, signed with a P-521 key, `kid` `k1` |
  | P-384 key published with `alg` `ES512` | header `ES384`, signed with that key |
  | P-384 key published with `use` `enc` | header `ES384`, signed with that key |
  | ML-DSA-65 key | header `ML-DSA-87`, signed with that ML-DSA-65 key |

- **Assertion:** every row is refused on Windows and on Linux.
- **Executable as:** integration

#### AC-7 — A key ID only selects a trusted key (T-3)

- **Verifies:** R-11
- **Security or auth:** yes
- **Given** the test issuer
- **When** tokens with the good token's claims are checked by both routes, each correctly signed by `k1` but with the `kid` below
- **Then** each is refused

  | `kid` |
  | --- |
  | missing |
  | `""` |
  | `k2`, which is not published |
  | `K1`, in the wrong letter case |
  | `../../dev/null` |
  | `' OR 1=1--` |
  | a 10,000-character string |

- **Assertion:** every row is refused on Windows and on Linux.
- **Executable as:** integration

#### AC-8 — Keys named inside a token are never used or fetched (T-4)

- **Verifies:** R-11
- **Security or auth:** yes
- **Given** a P-384 key pair the app does not trust, and a listener that serves its public key and certificate and counts requests
- **When** a token signed with that key is checked by both routes with each header in turn: `jwk` holding the public key; `jku` pointing to the listener; `x5u` pointing to the listener; `x5c` holding the certificate. Each is sent once with `kid` `k1` and once with no `kid`. The good token is also sent twice more, once with a `jku` and once with an `x5u` header added before `k1` signs it.
- **Then** no key is taken from the token, and no request is made
- **Assertion:** the 8 tokens signed with the untrusted key are refused. Requests received by the listener == 0 across all 10 tokens. Same result on Windows and on Linux, and with DPoP on.
- **Executable as:** integration

#### AC-9 — Type and audience are always checked (T-5)

- **Verifies:** R-10
- **Security or auth:** yes
- **Given** the test issuer
- **When** each token below, correctly signed by `k1` and otherwise equal to the good token, is checked by both routes
- **Then** the result is as listed

  | Token | Result |
  | --- | --- |
  | `typ` `at+jwt`, or `application/at+jwt` | accepted |
  | `typ` missing, `JWT`, `at+JWT`, `dpop+jwt` | refused |
  | an ID token: `typ` `JWT`, `aud` `client-1` | refused |
  | `aud` `https://other.test`; `aud` missing; `aud` `[]`; `aud` `https://api.test/` | refused |
  | `aud` `["https://other.test", "https://api.test"]` | accepted |

- **Assertion:** every row gives its result on Windows and on Linux.
- **Executable as:** integration

#### AC-10 — A key counts for its own issuer only (T-5)

- **Verifies:** R-6, R-10, R-17
- **Security or auth:** yes
- **Given** an API that trusts the test issuer and names two outside providers, each on its own: `https://provider.test` with `RS256` and key `p1`, and `https://provider-two.test` with `PS256` and key `p2`. Both keys are 3072-bit RSA.
- **When** each token below, otherwise valid, is checked
- **Then** it is refused

  | Signed by | `alg` | `iss` | `kid` |
  | --- | --- | --- | --- |
  | `p1` | `RS256` | `https://issuer.test` | `p1` |
  | `k1` | `ES384` | `https://provider.test` | `k1` |
  | `k1` | `ES384` | `https://unknown.test` | `k1` |
  | `k1` | `ES384` | missing | `k1` |
  | a provider key that is also named `k1` | `RS256` | `https://issuer.test` | `k1` |
  | `p2` | `PS256` | `https://provider.test` | `p2` |
  | `p2` | `RS256` | `https://provider.test` | `p2` |
  | `p1` | `RS256` | `https://provider-two.test` | `p1` |
  | `p1` | `PS256` | `https://provider.test` | `p1` |
  | `p2` | `RS256` | `https://provider-two.test` | `p2` |

- **Assertion:** every row is refused on Windows and on Linux. One token from each of the three trusted issuers, signed with its own key and algorithm, is accepted. When the API names only `https://provider.test`, the valid token from `https://provider-two.test` is refused.
- **Executable as:** integration

#### AC-11 — Times are checked with 60 seconds of difference

- **Verifies:** R-9, NFR-2
- **Security or auth:** yes
- **Given** the test clock
- **When** tokens with these times are checked by both routes
- **Then** the result is as listed

  | Time in the token | Result |
  | --- | --- |
  | `exp` 59 seconds ago | accepted |
  | `exp` 61 seconds ago | refused |
  | `nbf` 59 seconds ahead | accepted |
  | `nbf` 61 seconds ahead | refused |
  | no `exp` | refused |
  | `exp` `"soon"`, as text | refused |

- **Assertion:** every row gives its result, so the allowed clock difference is <= 60 seconds.
- **Executable as:** integration

#### AC-12 — A new token lasts 10 minutes unless the app says otherwise

- **Verifies:** R-8
- **Security or auth:** yes
- **Given** the test clock
- **When** the app makes a signed token with each lifetime below
- **Then** the result is as listed

  | Stated lifetime | Result |
  | --- | --- |
  | none | `exp` − `iat` == 600 |
  | 5 minutes | `exp` − `iat` == 300 |
  | 24 hours | `exp` − `iat` == 86400 |
  | 0 seconds | clear error containing `lifetime` |
  | −1 second | clear error containing `lifetime` |

- **Assertion:** every row gives its result.
- **Executable as:** unit

#### AC-13 — JSON form and malformed input are refused (T-14)

- **Verifies:** R-12
- **Security or auth:** yes
- **Given** the good token and an encrypted good token
- **When** each input below is checked by both routes
- **Then** it is refused, with no server error

  | Covers | Input |
  | --- | --- |
  | T-14 | the good token in flattened JSON form; in general JSON form; the encrypted token in both JSON forms |
  | Empty | `""`; one space; `..`; `....` |
  | Wrong shape | 1, 2, 4 and 6 parts; a part cut off halfway; a trailing `=`; a `+` or `/` in a part; a space or line break inside |
  | Wrong content | a header that is not JSON; a header that is a JSON array; claims that are not JSON; a header naming `alg` twice |
  | Very large | a 1,000,000-character string |

- **Assertion:** every row is refused on Windows and on Linux. Responses with status 500 or higher == 0, and direct use throws no error other than the documented refusal. A server limit that answers a very large header with status 431 also counts as refused.
- **Executable as:** integration

#### AC-14 — Text can never be a signing key (T-15)

- **Verifies:** R-14
- **Security or auth:** yes
- **Given** the public members of every package
- **When** they are listed by reflection, and a symmetric key made from the 64-character text `correct-horse-battery-staple-` repeated and cut to length is given wherever a signing or checking key is accepted
- **Then** no member takes text or raw bytes as a signing key, and every symmetric key is refused
- **Assertion:** public members that take a signing or checking key as `string`, `char[]`, `byte[]` or a span of either == 0. The list of key-taking members is in §3. Every attempt with the symmetric key, and with a JWK of `kty` `oct`, gives a clear error. Same result on Windows and on Linux.
- **Executable as:** unit

_Safe defaults and named choices_

#### AC-15 — One step gives the full rules, and a missing setting stops the app

- **Verifies:** R-4
- **Security or auth:** yes
- **Given** an API that uses only the one setup step
- **When** it starts with each configuration below. Direct use is given the same settings.
- **Then** the result is as listed

  | Issuer | Audience | Result |
  | --- | --- | --- |
  | `https://issuer.test` | `https://api.test` | starts; `GET /me` returns 200 with the good token and 401 with no token |
  | missing | `https://api.test` | clear error containing `issuer` |
  | `""` | `https://api.test` | clear error containing `issuer` |
  | `https://issuer.test` | missing | clear error containing `audience` |
  | `https://issuer.test` | `" "` | clear error containing `audience` |

- **Assertion:** every row gives its result. In direct use, the error comes before any token is checked. The word is matched ignoring case.
- **Executable as:** integration

#### AC-16 — No setting turns a core check off

- **Verifies:** R-5
- **Security or auth:** yes
- **Given** the test API, whose code tries to loosen the Microsoft.IdentityModel settings after the one setup step
- **When** each setting below is applied and the matching token is sent
- **Then** the app does not start, or the token is still refused

  | Attempt | Token sent |
  | --- | --- |
  | `RequireSignedTokens` = false | `alg` `none` |
  | `ValidAlgorithms` adds `ES256`, or is null | `ES256`, signed by a published P-256 key |
  | `ValidateIssuer` = false | `iss` `https://unknown.test` |
  | `ValidateAudience` = false | `aud` `https://other.test` |
  | `ValidateLifetime` = false | `exp` 1 hour ago |
  | `RequireExpirationTime` = false | no `exp` |
  | `ClockSkew` = 10 minutes | `exp` 2 minutes ago |
  | `ValidTypes` = null | `typ` `JWT` |
  | `TryAllIssuerSigningKeys` = true | signed by `k1`, `kid` `k2` |
  | an own signature, algorithm, issuer, audience, lifetime, type or key check that always says yes (7 rows) | the matching bad token above, and for signature and key, a token signed by an untrusted key |

- **Assertion:** responses with status 200 == 0. A setting that §3 leaves no way to reach passes, and the results record it as unreachable.
- **Executable as:** integration

#### AC-17 — The set of named choices is short and fixed

- **Verifies:** R-5
- **Security or auth:** yes
- **Given** the list of named choices in §3. It holds at least `ES512`, `ML-DSA`, an outside RSA provider, private key export and an issuer's own token type.
- **When** the public options of every package are listed by reflection
- **Then** every option that loosens a rule is on that list
- **Assertion:** public options that are neither on the §3 list of named choices nor on the §3 list of ordinary settings == 0. Every named choice is off in a default configuration.
- **Executable as:** unit

_Encrypted tokens_

#### AC-18 — Encrypted tokens are signed first and use the house pair

- **Verifies:** R-2
- **Security or auth:** yes
- **Given** a P-384 recipient key, and an API set up with its private half
- **When** the app makes an encrypted token with the good token's claims and sends it to `GET /me`
- **Then** it has the house form, and the API accepts it
- **Assertion:** the token has 5 parts. Its header has `alg` `ECDH-ES+A256KW`, `enc` `A256GCM`, `cty` `JWT`, an `epk` with `kty` `EC` and `crv` `P-384`, and no `zip`. Decrypting it with the recipient key gives a 3-part token with `alg` `ES384`. `GET /me` returns 200 with `sub` == `user-1`.
- **Executable as:** integration

#### AC-19 — A bad sender key is refused before use (T-8)

- **Verifies:** R-13
- **Security or auth:** yes
- **Given** encrypted tokens that are correct except for `epk`, and a decryption key that counts its key agreements (seam set in §3)
- **When** each is checked by both routes
- **Then** it is refused, and no key is derived from it

  | `epk` |
  | --- |
  | a valid P-256 point with `crv` `P-256` |
  | a valid P-521 point with `crv` `P-521` |
  | an `OKP` key with `crv` `X25519` |
  | `crv` `P-384` with a point that is not on the curve |
  | `crv` `P-384` with x = 0 and y = 0 |
  | `crv` `P-384` with x equal to the field prime |
  | `crv` `P-384` with x 47 bytes long |
  | `y` missing |
  | `epk` missing |

- **Assertion:** every row is refused, and the count of key agreements == 0, on Windows and on Linux.
- **Executable as:** integration

#### AC-20 — Content keys and IVs never repeat (T-9)

- **Verifies:** R-13
- **Security or auth:** yes
- **Given** one recipient key and one signing key
- **When** 10,000 encrypted tokens with the same claims are made by 8 tasks at once, and the test recovers each content key with the recipient key
- **Then** no value repeats
- **Assertion:** distinct content keys == 10,000. Distinct IVs == 10,000. Distinct `epk` values == 10,000. Every IV is 12 bytes. Same result on Windows and on Linux.
- **Executable as:** integration

#### AC-21 — A changed encrypted token is refused (T-9)

- **Verifies:** R-13
- **Security or auth:** yes
- **Given** a valid encrypted token
- **When** one bit is changed in turn in the decoded header, encrypted key, IV, ciphertext and tag, and the tag is separately cut to 12 bytes and to 0 bytes
- **Then** each changed token is refused
- **Assertion:** 7 of 7 are refused by both routes, on Windows and on Linux.
- **Executable as:** integration

#### AC-22 — Compressed and password-wrapped tokens are refused without the work (T-10, T-11)

- **Verifies:** R-13
- **Security or auth:** yes
- **Given** the encrypted tokens below
- **When** each is checked by both routes
- **Then** it is refused without the work the token asks for

  | Covers | Token |
  | --- | --- |
  | T-10 | house pair, `zip` `DEF`, holding the compressed good token |
  | T-10 | house pair, `zip` `DEF`, whose content expands to 100 MB |
  | T-11 | `alg` `PBES2-HS256+A128KW`, `p2c` 2,000,000,000 |
  | T-11 | `alg` `PBES2-HS384+A192KW`, `p2c` 2,000,000,000 |
  | T-11 | `alg` `PBES2-HS512+A256KW`, `p2c` 2,000,000,000 |

- **Assertion:** every row is refused on Windows and on Linux. Checking the 100 MB token allocates less than 10 MB. Each `PBES2` token is refused in less than 1 second. The two limits only show that the work was not done. They are not speed targets.
- **Executable as:** integration

#### AC-23 — An encrypted token gives claims only from a checked signed token (T-12)

- **Verifies:** R-13
- **Security or auth:** yes
- **Given** tokens encrypted to the API's public key with the house pair
- **When** each content below is checked by both routes
- **Then** it is refused, and the caller gets no claim

  | Content |
  | --- |
  | the good claims as plain JSON |
  | a token with `alg` `none` |
  | a token signed by an untrusted P-384 key, `kid` `k1` |
  | the good token with its signature removed |
  | the good token with `exp` 61 seconds ago |
  | the good token with `aud` `https://other.test` |
  | the good token with `typ` `JWT` |
  | another encrypted token that holds the good token |
  | nothing |

- **Assertion:** every row is refused, and the count of claims the caller can read == 0, on Windows and on Linux.
- **Executable as:** integration

#### AC-24 — Key wraps and encryption off the list are refused (T-13)

- **Verifies:** R-13
- **Security or auth:** yes
- **Given** the good token, encrypted correctly with each value below to a key the app holds
- **When** it is checked by both routes
- **Then** it is refused
- **Assertion:** every value is refused on Windows and on Linux. `alg`: `RSA1_5`, `RSA-OAEP`, `RSA-OAEP-256`, `dir`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `A256KW`, `A256GCMKW`. `enc`, with the house key wrap: `A128GCM`, `A192GCM`, `A128CBC-HS256`, `A256CBC-HS512`.
- **Executable as:** integration

#### AC-25 — Every decryption failure looks the same (T-13)

- **Verifies:** R-13
- **Security or auth:** yes
- **Given** one failing token of each kind: a changed encrypted key, an encrypted key of the wrong length, a changed tag, a changed ciphertext, an off-curve `epk`, `alg` `RSA1_5`, and a token encrypted to another recipient
- **When** each is checked by both routes
- **Then** the caller cannot tell the failures apart
- **Assertion:** in direct use, all 7 give the same error type and message, and no inner error. Through the API, all 7 responses are equal in status, body and headers, apart from `Date`. Same result on Windows and on Linux.
- **Executable as:** integration

_Keys for publishing_

#### AC-26 — Published keys are public only (T-7)

- **Verifies:** R-15
- **Security or auth:** yes
- **Given** a private key of each kind: P-384 for signing, P-521, ML-DSA-65, ML-DSA-87, P-384 for encryption, and an OpenBao key
- **When** each is turned into a JWK and into a key set without a named choice
- **Then** the result holds public material only
- **Assertion:** no JSON object at any depth has a member `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` or `priv`. Each key has a non-empty `kid` and exactly one `alg`. Each signing key in that form checks a token signed by its private key. A key of `kty` `oct` gives a clear error. Same result on Windows and on Linux.
- **Executable as:** integration

#### AC-27 — Private material comes out only by the named choice

- **Verifies:** R-15, R-5
- **Security or auth:** yes
- **Given** the private keys of AC-26
- **When** each is exported with the named choice (name set in §3)
- **Then** the private part is present, and the key read back can sign or decrypt
- **Assertion:** `d` decodes to 48 bytes for P-384 and 66 bytes for P-521. `priv` decodes to 32 bytes for both `ML-DSA` sizes. A token made with the key read back is accepted. The OpenBao key gives a clear error, and no private part.
- **Executable as:** unit

_Other systems_

#### AC-28 — Tokens pass both ways with panva/jose

- **Verifies:** R-16
- **Security or auth:** yes
- **Given** the latest stable panva/jose, set to accept only the algorithm of the row, and keys exchanged as public JWKs
- **When** each row runs in both directions: the library makes and panva/jose checks, then panva/jose makes and the library checks

  | Token |
  | --- |
  | signed with `ES384` |
  | signed with `ES512` |
  | signed with `ML-DSA-65` |
  | signed with `ML-DSA-87` |
  | signed with `ES384`, then encrypted with `ECDH-ES+A256KW` and `A256GCM` on P-384 |

- **Then** the receiver accepts the token
- **Assertion:** 10 of 10 checks accept, and each gives `sub` == `user-1`, on Windows and on Linux.
- **Executable as:** integration

#### AC-29 — Outside RSA tokens need a named provider and 3072 bits

- **Verifies:** R-17, R-5, NFR-2
- **Security or auth:** yes
- **Given** an outside provider `https://provider.test` with an RSA key `p1`, that sends `typ` `at+jwt`
- **When** its otherwise valid token is sent to an API set up as listed
- **Then** the result is as listed

  | API accepts | Token `alg` | Key size | Result |
  | --- | --- | --- | --- |
  | no outside provider | `RS256` | 3072 | refused |
  | no outside provider | `PS256` | 3072 | refused |
  | the provider with `RS256` | `RS256` | 3072 | accepted |
  | the provider with `RS256` | `RS256` | 4096 | accepted |
  | the provider with `RS256` | `RS256` | 3008 | refused |
  | the provider with `RS256` | `RS256` | 2048 | refused |
  | the provider with `RS256` | `PS256` | 3072 | refused |
  | the provider with `RS256` | `RS512` | 3072 | refused |
  | the provider with `PS256` | `PS256` | 3072 | accepted |
  | the provider with `PS256` | `PS256` | 2048 | refused |

- **Assertion:** every row gives its result, so the smallest accepted RSA key is >= 3072 bits. The good token is accepted in every setup.
- **Executable as:** integration

#### AC-30 — Another token type is accepted only from the issuer it is named for

- **Verifies:** R-10, R-17
- **Security or auth:** yes
- **Given** the AC-29 API with `RS256`, which names `JWT` as the exact type for `https://provider.test` only
- **When** otherwise valid tokens are sent
- **Then** the result is as listed

  | Issuer | `typ` | Result |
  | --- | --- | --- |
  | provider | `JWT` | accepted |
  | provider | `at+jwt` | refused |
  | provider | missing | refused |
  | test issuer | `JWT` | refused |
  | test issuer | `at+jwt` | accepted |

- **Assertion:** every row gives its result. Naming an empty type gives a clear error containing `type`.
- **Executable as:** integration

_Signing through OpenBao_

#### AC-31 — OpenBao keys sign house tokens

- **Verifies:** R-18
- **Security or auth:** yes
- **Given** a running OpenBao whose reported version is 2.7.4 or later, with a P-384, a P-521, an ML-DSA-65 and an ML-DSA-87 signing key
- **When** the app signs a token with each key, then OpenBao rotates the P-384 key and the app signs again
- **Then** every token is accepted
- **Assertion:** 5 of 5 tokens are accepted by the library and by panva/jose, using only the public keys that the library publishes. Their `alg` values are `ES384`, `ES512`, `ML-DSA-65`, `ML-DSA-87` and `ES384`. The two P-384 tokens have different `kid` values. Same result on Windows and on Linux.
- **Executable as:** integration

#### AC-32 — A vault key never leaves OpenBao

- **Verifies:** R-18
- **Security or auth:** yes
- **Given** keys that OpenBao marks as not exportable, an app credential that may only sign and read public keys, and OpenBao's audit log turned on
- **When** AC-31 runs with that credential
- **Then** it passes, and the app only ever asks for signatures and public keys
- **Assertion:** requests in the audit log other than sign-in, sign and read public key == 0. Requests to an export or backup path == 0.
- **Executable as:** integration

#### AC-33 — When OpenBao cannot sign, no token is made

- **Verifies:** R-18
- **Security or auth:** yes
- **Given** an app set up to sign through OpenBao
- **When** it makes a token in each case below
- **Then** it gets a clear error and no token

  | Case | Error contains |
  | --- | --- |
  | OpenBao is stopped | `OpenBao` |
  | OpenBao refuses the credential | `OpenBao` |
  | the key does not exist | the key's name |
  | the key is P-256, Ed25519 or RSA-3072 (3 rows) | the key's name |
  | OpenBao accepts the connection and never answers, and the caller cancels after 2 seconds | a cancellation error, within 5 seconds of the cancel |

- **Assertion:** every row gives its error. Tokens made == 0. No error contains the credential. After OpenBao is started again, the next token is made without restarting the app.
- **Executable as:** integration

_Withdrawn and new keys_

#### AC-34 — A withdrawn key stops working within 1 hour (T-6)

- **Verifies:** R-19, NFR-2
- **Security or auth:** yes
- **Given** the test API, which has just read keys `k1` and `k2`, and tokens signed by each that last 3 hours. The same steps run in direct use.
- **When** the issuer removes `k1` from its key set, stays reachable, and the test clock moves on. In a second run, the issuer publishes an empty key set, `{"keys":[]}`.
- **Then** tokens signed by the withdrawn key are refused from 60 minutes on
- **Assertion:** at 60, 61, 90 and 120 minutes after the removal, the `k1` token is refused. The `k2` token returns 200 at each time in the first run, and is refused at each time in the second. Longest trust in a withdrawn key <= 60 minutes. The app is not restarted. Same result on Windows and on Linux.
- **Executable as:** integration

#### AC-35 — An issuer that cannot be reached is trusted for 1 hour

- **Verifies:** R-19, NFR-4
- **Security or auth:** yes
- **Given** the test API right after a successful read of the issuer's keys, and good tokens that last 3 hours
- **When** the issuer fails in each way below for 70 minutes, and then works again

  | Failure |
  | --- |
  | the connection is refused |
  | status 503 |
  | the answer never completes |
  | status 200 with the body `not json` |

- **Then** its tokens are accepted for the first hour, refused after it, and accepted again once the issuer works
- **Assertion:** for each failure: at 1, 30 and 59 minutes, status 200. At 61 and 69 minutes, status 401. At 75 minutes or earlier, status 200 again without a restart. If the issuer is already down when the app starts, the app starts, tokens get 401, and they get 200 within 5 minutes of the issuer working.
- **Executable as:** integration

#### AC-36 — A new key works without a restart

- **Verifies:** R-20
- **Security or auth:** yes
- **Given** the test API, which has read the key set holding only `k1`
- **When** 10 minutes later the issuer adds `k2` and signs a token with it, and the token is sent once a minute
- **Then** it is accepted within 5 minutes
- **Assertion:** status 200 no later than 5 minutes after `k2` was published. The `k1` token returns 200 throughout. The app is not restarted.
- **Executable as:** integration

#### AC-37 — Unknown key IDs cannot flood the issuer

- **Verifies:** R-21, NFR-2
- **Security or auth:** yes
- **Given** the test API after its first read of the key set, and a counter on the issuer's key set address
- **When** 1,000 tokens, each with a different random `kid`, are sent 50 at a time while the test clock stands still
- **Then** they cause at most one more read
- **Assertion:** extra key set reads <= 1. All 1,000 tokens get status 401. The good token gets 200 during and after. After the clock moves 5 minutes, another 1,000 cause <= 1 more read beyond any scheduled one.
- **Executable as:** integration

_DPoP_

**The DPoP test API** is the test API with DPoP turned on and a record of used proofs supplied. **The good proof** is made by a caller with its own P-384 key. Its header has `typ` `dpop+jwt`, `alg` `ES384` and `jwk` with the public key. Its claims are a new `jti`, `htm` `GET`, `htu` `https://api.test/me`, `iat` now, and `ath`, the base64url SHA-256 of the access token. **The bound token** is the good token plus `cnf.jkt`, the RFC 7638 SHA-256 thumbprint of the caller's key. A good request sends `Authorization: DPoP <bound token>` and one `DPoP` header.

#### AC-38 — DPoP is off until the API turns it on

- **Verifies:** R-22
- **Security or auth:** yes
- **Given** the test API, with DPoP not turned on
- **When** the good token is sent as `Bearer`, and a request with no token is sent
- **Then** the API works as an ordinary bearer API
- **Assertion:** the first returns 200. The second returns 401 with a `WWW-Authenticate` header that starts with `Bearer` and does not contain `DPoP`.
- **Executable as:** integration

#### AC-39 — A valid proof is accepted

- **Verifies:** R-23, NFR-2
- **Security or auth:** yes
- **Given** the DPoP test API
- **When** good requests are sent with these variations, each with a new `jti`
- **Then** each is accepted

  | Variation |
  | --- |
  | none |
  | `POST /me` with `htm` `POST` |
  | request to `/me?x=1`, `htu` still `https://api.test/me` |
  | `htu` `https://API.test:443/me` |
  | `iat` 59 seconds ago |
  | `iat` 59 seconds ahead |
  | the same bound token again, with a new proof |
  | `alg` `ES512` with a P-521 key that the bound token names, and the `ES512` choice made |

- **Assertion:** every row returns 200 with `sub` == `user-1`.
- **Executable as:** integration

#### AC-40 — With DPoP on, a plain bearer token is refused (T-16)

- **Verifies:** R-22, R-23
- **Security or auth:** yes
- **Given** the DPoP test API
- **When** each request below is sent
- **Then** it is refused

  | Request |
  | --- |
  | `Bearer` with the good token, no proof |
  | `Bearer` with the bound token, no proof |
  | `Bearer` with the bound token and a good proof |
  | `DPoP` with the bound token, no proof |
  | `DPoP` with the good token, which names no key, and a good proof |
  | no token |

- **Assertion:** every row returns 401 with a `WWW-Authenticate` header whose scheme is `DPoP`, on Windows and on Linux.
- **Executable as:** integration

#### AC-41 — A wrong proof is refused (T-16, T-7)

- **Verifies:** R-23, NFR-2
- **Security or auth:** yes
- **Given** the DPoP test API
- **When** a good request is sent with one thing changed, and the proof signed again where that is possible
- **Then** it is refused

  | Part | Change |
  | --- | --- |
  | Method and address | `htm` `POST`; `htm` missing; `htu` `https://api.test/other`; `htu` `https://other.test/me`; `htu` `http://api.test/me`; `htu` missing |
  | Token | `ath` of another token; `ath` missing |
  | Key | proof signed by another key with that key in `jwk`; signed by another key with the caller's key in `jwk`; `jwk` missing; `jwk` also holding `d` (T-7) |
  | Age | `iat` 61 seconds ago; `iat` 61 seconds ahead; `iat` missing; `iat` `"now"`, as text |
  | Identity | `jti` missing; `jti` `""` |
  | Form | `typ` `JWT`; `typ` missing; `alg` `none`; `alg` `HS256`; `alg` `ES256` with a P-256 key; `alg` `ES512` with a P-521 key that the bound token names, without the `ES512` choice; `alg` `ML-DSA-65` with an ML-DSA-65 key that the bound token names, with the `ML-DSA` choice made; two `DPoP` headers; an empty `DPoP` header; a proof in JSON form |

- **Assertion:** every row returns 401 on Windows and on Linux. No proof older than 60 seconds is accepted.
- **Executable as:** integration

#### AC-42 — A proof works once (T-16)

- **Verifies:** R-24
- **Security or auth:** yes
- **Given** the DPoP test API, and a proof that was just accepted
- **When** it is used again in each way below
- **Then** it is refused

  | Second use |
  | --- |
  | the same request at once |
  | the same request 30 seconds later |
  | the first use had `iat` 59 seconds ahead, and the second comes 117 seconds after the first |
  | the same proof with its ECDSA signature rewritten to the other valid form, `s` replaced by `n − s` |
  | a new proof from the same key with the same `jti` and a new `iat` |

- **Assertion:** every first use returns 200 and every second use returns 401, on Windows and on Linux.
- **Executable as:** integration

#### AC-43 — A proof works once across copies of an API

- **Verifies:** R-24, NFR-3
- **Security or auth:** yes
- **Given** 2 copies of the DPoP test API that share one record of used proofs
- **When** each of 100 good requests is sent to both copies at the same moment. A 101st is sent to copy 1, and then to copy 2.
- **Then** each proof is accepted once
- **Assertion:** for each of the 100 proofs, exactly 1 response is 200 and exactly 1 is 401. For the 101st, copy 1 returns 200 and copy 2 returns 401.
- **Executable as:** integration

#### AC-44 — An API with DPoP on must say how it records proofs

- **Verifies:** R-24
- **Security or auth:** yes
- **Given** an API that turns DPoP on
- **When** it starts with each setup below
- **Then** the result is as listed

  | Setup | Result |
  | --- | --- |
  | neither a shared record nor the one-copy statement | does not start; the error names both choices (names set in §3) |
  | a shared record | starts; a good request returns 200 |
  | the one-copy statement | starts; a good request returns 200, and the same request again returns 401 |

- **Assertion:** every row gives its result.
- **Executable as:** integration

#### AC-45 — If the record of proofs fails, the request is refused

- **Verifies:** R-24
- **Security or auth:** yes
- **Given** the DPoP test API, whose shared record throws an error, or does not answer within the time limit set in §3
- **When** a good request is sent
- **Then** it is refused, because the library cannot tell whether the proof was used
- **Assertion:** in both cases the status is 401 or 503 (§3 picks one), and the endpoint's code does not run. When the record works again, a new good request returns 200 without a restart.
- **Executable as:** integration

#### AC-46 — Proofs from two independent senders are accepted

- **Verifies:** R-25
- **Security or auth:** yes
- **Given** the DPoP test API, and callers that use the latest stable panva `dpop` and `Duende.AccessTokenManagement`, each with its own P-384 key and `ES384`
- **When** each sender makes a proof for `GET /me` and for `POST /me`, and sends it with a token bound to its key
- **Then** the API accepts it
- **Assertion:** 4 of 4 requests return 200, on Windows and on Linux. Sending any of the 4 proofs again returns 401.
- **Executable as:** integration

_Speed_

#### AC-47 — Token work is within 10% of Microsoft.IdentityModel

- **Verifies:** R-26, NFR-1
- **Security or auth:** no
- **Given** the release build, and Microsoft.IdentityModel at the version the library uses, on one Windows machine and one Linux machine. The tool and the handling of noise are set in §3.
- **When** each operation is measured for both sides with the same key and the good token's claims
- **Then** the library is within the limit

  | Operations | Limit |
  | --- | --- |
  | make and check, for `ES384`, `ES512`, `ML-DSA-65` and `ML-DSA-87` (8) | 1.10 |
  | check `RS256` and `PS256` with a 3072-bit key (2) | 1.10 |
  | open and check an encrypted token (1) | 1.10 |
  | make an encrypted token; sign through OpenBao; check a DPoP proof (3) | recorded, no limit |

- **Assertion:** for each of the 11 limited operations on each machine, library mean time ÷ Microsoft.IdentityModel mean time <= 1.10. The report also holds a mean time for each of the 3 recorded operations. An `ML-DSA` row that a machine cannot run is recorded as not supported there, and must be measured on the other.
- **Executable as:** integration

_Password rules_

#### AC-48 — One step turns on all the password rules

- **Verifies:** R-27
- **Security or auth:** yes
- **Given** an app with ASP.NET Identity and the one password step (name set in §3), set to required length 8, maximum length 64 and maximum repeat count 3, with no other password setup
- **When** a 65-character password with no repeats is checked by the app's `UserManager`, and a `<newpassword>` tag is rendered
- **Then** the check and the tag both apply the rules
- **Assertion:** the errors include code `PasswordTooLong`. The tag renders an `input` with `type` `password`, `autocomplete` `new-password`, `minlength` `8`, `maxlength` `64`, and `passwordrules` == `minlength: 8; required: lower; required: upper; required: digit; required: special; maxlength: 64; max-consecutive: 3;`.
- **Executable as:** integration

#### AC-49 — Invalid password settings are rejected by name

- **Verifies:** R-28
- **Security or auth:** yes
- **Given** each setting below, through (a) the one step, and (b) ASP.NET Identity's own two steps, which are setting the extended password options and then adding the extended validator
- **When** for (a) the app starts; for (b) the password `Valid-Password-1` is checked, and separately a `<newpassword>` tag is rendered
- **Then** the setting is rejected with a message that names it

  | Setting | Message contains |
  | --- | --- |
  | `MaxLength` = 0 | `MaxLength` |
  | `MaxLength` = −1 | `MaxLength` |
  | `MaxConsecutiveChars` = 0 | `MaxConsecutiveChars` |
  | `MaxConsecutiveChars` = −1 | `MaxConsecutiveChars` |
  | `RequiredLength` = 12, `MaxLength` = 10 | `MaxLength` and `RequiredLength` |

- **Assertion:** for (a), the app does not start in 5 of 5 rows. For (b), the check and the tag each throw in 5 of 5 rows, and neither gives a validation result. The message, or that of an inner error, contains the listed names. `MaxLength` equal to `RequiredLength` starts normally, and so does no value for both limits.
- **Executable as:** integration

#### AC-50 — Every password gives a result

- **Verifies:** R-29
- **Security or auth:** yes
- **Given** the extended validator with maximum length 64 and maximum repeat count 3. "No repeats" means that no two neighboring characters are equal.
- **When** each password is checked by the validator, and then used to create a user through `UserManager`
- **Then** the validator gives the listed result, and nothing throws

  | Password | Validator result |
  | --- | --- |
  | empty | success; required length is another rule |
  | 2 spaces | success |
  | 4 spaces | `TooManyConsecutiveCharacters` |
  | 65 spaces | `PasswordTooLong` and `TooManyConsecutiveCharacters` |
  | `aaa` | success |
  | `aaaa` | `TooManyConsecutiveCharacters` |
  | `aAaA` | success |
  | 64 characters, no repeats | success |
  | 65 characters, no repeats | `PasswordTooLong` |
  | 10,000 characters, no repeats | `PasswordTooLong` |

- **Assertion:** every row gives its result, and exceptions thrown == 0. With no value for both limits, `aaaaaaaa` and the 10,000-character password succeed. Each password test at commit `040afc1` still exists, or §3 lists it with the reason it changed.
- **Executable as:** unit

#### AC-51 — Password messages read like ASP.NET Identity's and can be replaced

- **Verifies:** R-30
- **Security or auth:** no
- **Given** maximum length 64 and maximum repeat count 3
- **When** a 65-character password with no repeats and `aaaa` are checked, first with the default messages and then with replacements registered by the app (way set in §3)
- **Then** the codes stay the same and the text is as listed

  | Code | Default text | Replacement |
  | --- | --- | --- |
  | `PasswordTooLong` | `Passwords must be no longer than 64 characters.` | `Le mot de passe ne doit pas dépasser 64 caractères.` |
  | `TooManyConsecutiveCharacters` | `Passwords must not contain more than 3 identical characters in a row.` | `Le mot de passe ne doit pas contenir plus de 3 caractères identiques à la suite.` |

- **Assertion:** code and description equal the table exactly in all 4 cases.
- **Executable as:** integration

_Release and upkeep_

#### AC-52 — Packages identify ValhallaTech

- **Verifies:** R-31
- **Security or auth:** no
- **Given** every package that `dotnet pack -c Release` makes at the release commit
- **When** its metadata, icon and assembly are read
- **Then** they name ValhallaTech and not upstream
- **Assertion:** for every package:
  - the ID is `ValhallaTech.Security.IdentityModel`, or starts with that and a period; the set of IDs equals the list in §3; the version is `1.0.0`;
  - `authors` contains `ValhallaTech`; the project and repository links are `https://github.com/IronSloth/IdentityModel-Supa`;
  - no metadata except the copyright contains `scottbrady` or `Scott Brady`, ignoring case;
  - the icon is a PNG of at least 128 × 128 pixels, with the same SHA-256 as the logo Fred supplied at the path set in §3;
  - the assembly name equals the package ID, and every public type's namespace starts with `ValhallaTech.Security.IdentityModel`.
- **Executable as:** build
- **Depends on:** Fred supplying the logo. Without it, this criterion fails, and that is reported.

#### AC-53 — License duties are met

- **Verifies:** R-32
- **Security or auth:** no
- **Given** every package and the source at the release commit
- **When** the license, copyright and source notices are read
- **Then** they meet Apache-2.0 section 4
- **Assertion:** each package holds the text of the repository's `LICENSE`. Its copyright contains `ValhallaTech`. `Copyright 2022 (c) Scott Brady` is in its copyright or in a notice file inside it. Source files that come from an upstream file and lack the change notice set in §3 == 0.
- **Executable as:** build

#### AC-54 — A project can install and use the packages from the feed

- **Verifies:** R-33
- **Security or auth:** no
- **Given** 1.0.0 published, and a new `net11.0` console project that references every package from `https://nuget.pkg.github.com/IronSloth/index.json`, with no project or local folder reference
- **When** it is restored, built and run. The program makes an `ES384` token and checks it.
- **Then** it works with the published packages
- **Assertion:** restore, build and run each exit with code 0, and the program prints `user-1`. In `obj/project.assets.json`, every ValhallaTech package is version `1.0.0`, and its assets are under `lib/net11.0/`.
- **Executable as:** integration

#### AC-55 — 1.0.0 is published only after every gate

- **Verifies:** R-34
- **Security or auth:** yes
- **Given** the release commit, and the time P at which the first 1.0.0 package appeared on the feed. The publish job runs in a protected GitHub environment (names set in §3).
- **When** the gate records are read through the GitHub API
- **Then** each gate was passed before P, and publishing waited for Fred
- **Assertion:**
  - the CI run on the release commit has `conclusion` `success` for its Windows and its Linux test job, finished before P;
  - the newest commit status for the Security Reviewer's approval of the whole release has `state` `success` and `created_at` before P;
  - `gh api repos/IronSloth/IdentityModel-Supa/environments/<name>` shows a `required_reviewers` rule whose only reviewer is Fred's account;
  - `gh api repos/IronSloth/IdentityModel-Supa/actions/runs/<publish run>/approvals` shows `state` `approved` by that account;
  - the publish job started after the first two records, and no other workflow or job can write packages.
- **Executable as:** integration
- **Depends on:** Fred's yes. No agent can give it. Until then the publish job waits, and that is the correct state.

#### AC-56 — Everything targets .NET 11 and C# 15

- **Verifies:** R-35
- **Security or auth:** no
- **Given** the release commit
- **When** each project's properties, the packages and the test results are read
- **Then** they show .NET 11, C# 15 and Microsoft.IdentityModel
- **Assertion:** for every project, the target frameworks are exactly {`net11.0`} and the evaluated `LangVersion` is `15` or `15.0`. `lib/` folders in each package == {`net11.0`}. The runtime in each test result is 11.0.1 or later in the 11.0 line. The packages depend on `Microsoft.IdentityModel.*`. Each readme states that .NET 11.0.1 is the minimum.
- **Executable as:** build

#### AC-57 — The whole suite passes on Windows and on Linux

- **Verifies:** R-36, R-7
- **Security or auth:** yes
- **Given** the CI run on the release commit
- **When** `dotnet test -c Release` runs in its Windows job and in its Linux job, and both sets of results are read
- **Then** every test passes on both, and every protection was tested on both
- **Assertion:** failed == 0 and skipped == 0 in each job. Each of T-1 to T-16 has at least 1 passed test in the Windows results and at least 1 in the Linux results. The results state for each system whether it supports `ML-DSA-65` and `ML-DSA-87`. At least one system supports both, and a system that does not ran AC-3 without the seam. The panva/jose and OpenBao tests are in both sets.
- **Executable as:** integration

#### AC-58 — Removed parts are gone

- **Verifies:** R-3, R-37
- **Security or auth:** yes
- **Given** the release commit and the built packages
- **When** they are searched
- **Then** none of the removed parts is present
- **Assertion:** each count == 0:
  - public types or members whose name contains `EdDsa`, `Ed25519`, `Ed448`, `Base16`, `Base62`, `ByteArrayExtensions` or `StreamExtensions`, ignoring case;
  - lines from `git ls-files samples`, and from `git ls-files specs/net10-four-pillar-hardening.md`;
  - tracked files that contain `jquery`, ignoring case, in their name or content, leaving out `specs/` and this check's own source file, at the one path set in §3;
  - lines from `git log --all --oneline -- specs/identitymodel-supa-requirements.md`;
  - direct or indirect references to `Duende.AspNetCore.Authentication.JwtBearer` in any project's restored packages.
- **Executable as:** build

#### AC-59 — The support statement is complete and backed by tests

- **Verifies:** R-38
- **Security or auth:** no
- **Given** the support statement in the 1.0.0 release (form and place set in §3), and the test results of AC-57
- **When** each entry is matched to the results
- **Then** every entry is true and backed by a passed test
- **Assertion:** the statement has an entry for each of `ES384`, `ES512`, `ML-DSA-65`, `ML-DSA-87`, `RS256`, `PS256`, `ECDH-ES+A256KW` and `A256GCM`. Each says yes or no for sign, check, encrypt and decrypt, on Windows and on Linux, and names at least 1 test for it. Every named test passed on that system. Entries with no passed test == 0. `RS256` and `PS256` say no for sign.
- **Executable as:** build

#### AC-60 — Each package has a readme with tested examples

- **Verifies:** R-39, R-25
- **Security or auth:** yes
- **Given** the readme inside each package, and the repository's `README.md`
- **When** each C# code block is compiled and run by the test suite (method set in §3)
- **Then** every example works, and the readmes cover what a developer needs
- **Assertion:** each package names a readme that it contains, and the readme holds that package's ID. Code blocks that fail to compile or fail their test == 0. Together the readmes hold an example for: direct use, the one API step, each named choice, encrypted tokens, OpenBao signing, turning on DPoP with each way of recording proofs, calling a DPoP API with `Duende.AccessTokenManagement`, and the one password step. Links to upstream's packages, badges, issues or releases == 0.
- **Executable as:** build

#### AC-61 — Every public member is described and guards against null

- **Verifies:** R-40
- **Security or auth:** no
- **Given** every public type, and every public or protected member, of every package
- **When** the XML documentation and the null information are read by reflection, and each public constructor and method is called with null for one parameter at a time that does not allow it
- **Then** each is described, states its nulls and rejects a wrong null
- **Assertion:** members with no summary, own or inherited == 0. Members with unknown null information == 0. Every such call throws `ArgumentNullException` whose `ParamName` is that parameter. A member whose name starts with `Try` returns `false` instead.
- **Executable as:** unit

#### AC-62 — The changelog lists every breaking change

- **Verifies:** R-41
- **Security or auth:** no
- **Given** the `1.0.0` entry of `CHANGELOG.md` at the release commit
- **When** it is searched for each topic below, by the phrases set in §3
- **Then** every topic is present

  | Topic |
  | --- |
  | new package IDs, and new namespaces |
  | .NET 11 only |
  | EdDSA removed, with its keys, key conversion and crypto provider |
  | Base16, Base62, byte array and stream helpers removed |
  | only the house algorithms are accepted |
  | keys are published with public material only |
  | invalid password settings are rejected, 0 included |
  | password messages reworded |
  | passwords made only of spaces give a result |
  | null arguments are rejected at once |

- **Assertion:** the `1.0.0` heading has an ISO date, and 10 of 10 topics are found under it.
- **Executable as:** lint

#### AC-63 — A clean build means analysis found nothing

- **Verifies:** R-42
- **Security or auth:** yes
- **Given** the release commit, and a copy with `_ = System.Security.Cryptography.MD5.Create();` and one public method with no description added to a library
- **When** `dotnet build -c Release --no-incremental` runs on each
- **Then** the release is clean, and the copy is reported
- **Assertion:** the release build exits 0 with `0 Warning(s)` and `0 Error(s)`. The output for the copy contains `CA5351` and `CS1591`. No project, shared build file or analyzer config turns analysis off, or sets `CS1591` or any `CA5` rule to `none` or `silent` for the whole project.
- **Executable as:** build

#### AC-64 — Dependencies are safe, current and open source at release

- **Verifies:** R-43, NFR-2
- **Security or auth:** yes
- **Given** every project at the release commit, tests included, on the release date. Direct dependencies are NuGet packages, npm packages used by tests, and actions used by workflows.
- **When** the advisory audits run, and each direct dependency is compared with its public registry
- **Then** none breaks the rules
- **Assertion:**
  - High or Critical advisories, indirect packages included == 0;
  - deprecated NuGet or npm packages == 0;
  - direct dependencies below their latest stable version == 0. "Latest stable" is the highest listed version with no prerelease label;
  - direct NuGet and npm dependencies whose license is not OSI-approved == 0.

  If a registry cannot be reached, the check fails and names the address. It is never skipped.
- **Executable as:** build

#### AC-65 — New versions and advisories arrive on their own

- **Verifies:** R-44
- **Security or auth:** yes
- **Given** the update tool (chosen in §3), set up on the default branch before release
- **When** the repository is read through the GitHub API on the release date
- **Then** the tool covers every direct dependency, and advisory alerts are on
- **Assertion:** the direct dependencies of AC-64 that the tool does not manage == 0. The tool has opened at least 1 issue or pull request by itself. `gh api repos/IronSloth/IdentityModel-Supa/vulnerability-alerts` returns status 204.
- **Executable as:** integration

#### AC-66 — Vulnerability reports reach a private channel

- **Verifies:** R-45
- **Security or auth:** yes
- **Given** `SECURITY.md` on the default branch, and the repository's settings
- **When** the file is searched, and `gh api repos/IronSloth/IdentityModel-Supa/private-vulnerability-reporting` is called
- **Then** the file points to the private channel, and the channel is open
- **Assertion:** the file contains `https://github.com/IronSloth/IdentityModel-Supa/security/advisories/new`, and holds no email address and no `scottbrady`. The call returns `{"enabled":true}`.
- **Executable as:** integration
- **Depends on:** Fred turning the setting on. No agent can do it. Until then this criterion fails, and that is reported.

#### AC-67 — Tests came before the code

- **Verifies:** R-46
- **Security or auth:** no
- **Given** the commit history up to the release commit, and the test chains in §3.4
- **When** each acceptance test of a chain, and each unit test it names, is run at the commit that added it
- **Then** it fails there because of its assertion, and passes at the release commit
- **Assertion:** tests that did not compile, or passed, at the commit that added them == 0, apart from the guards that §3.7 names with a reason. Work items that change library behavior and have no unit test that failed first == 0. Failures at the release commit == 0.
- **Executable as:** integration

#### AC-68 — Coverage is at least 80% for each package

- **Verifies:** R-46
- **Security or auth:** no
- **Given** the coverage report of the CI run on the release commit, and a made-up report that shows one package at 79.9%
- **When** the coverage gate runs on each
- **Then** the release passes, and the made-up report fails
- **Assertion:** line coverage >= 80.0% for every package, each on its own. For the made-up report, the gate's exit code is not 0, and its output names the package and `79.9`.
- **Executable as:** build

### 2.4 Success metrics

_How we know it worked after it ships. Metric, current baseline, target, measurement source._

| ID | Metric | Baseline | Target | Measured by |
| --- | --- | --- | --- | --- |
| M-1 | Token safety settings that a new ValhallaTech API writes by hand | 6, the settings in the house attack research's example setup | 2, the issuer and the audience | The code of the first API that uses the library, read when it is merged |
| M-2 | ValhallaTech .NET 11 projects that make or check tokens through the library | 0 | At least 1 within 90 days of 1.0.0 | Package references in ValhallaTech repositories |
| M-3 | Tokens wrongly accepted by a released version | n/a, no release yet | 0 | Security advisories on the repository |
| M-4 | Time from a High or Critical advisory on a dependency to a merged fix | unknown, needs instrumentation | 7 days or less | Advisory dates compared with merge dates of the update tool's pull requests |
| M-5 | Days a direct dependency stays behind its latest stable version | unknown, first measured by AC-64 | 0 at each release, 14 or fewer in between | The update tool's pull requests |
| M-6 | Server errors in an app that come from the password rules | unknown, needs instrumentation in the app | 0 | The app's error log |
| M-7 | Vulnerability reports that arrive through private reporting | 0, no 1.0.0 yet | All of them | Security advisories list on the repository |

### 2.5 Out of scope

_Carried forward from §1.4, plus anything cut during PRD authoring._

**Carried forward from §1.4**

- **NG-1:** any algorithm off the house list, including post-quantum encryption.
- **NG-2:** EdDSA in any form, including checking old tokens.
- **NG-3:** making or reading `A256CBC-HS512` tokens.
- **NG-4:** a cancelled-token list, refresh tokens or a sign-in server.
- **NG-5:** opening encrypted tokens with a vault key, and any vault other than OpenBao.
- **NG-6:** making DPoP proofs for .NET callers.
- **NG-7:** the Base16, Base62, byte array and stream helpers.
- **NG-8:** a sample app.
- **NG-9:** attacks that only an app or sign-in server can stop.
- **NG-10:** publishing to nuget.org.
- **NG-11:** work shaped by other repositories, or migration help beyond the changelog.
- **NG-12:** .NET versions other than 11, and staying mergeable with upstream.
- **NG-13:** the rest of the earlier spec.

macOS is neither tested nor promised (A-13). Shipped translations of the password messages are not included. The app supplies its own (R-30).

**Cuts.** CUT-1 is the only one. Fred accepted it at Gate 1, 2026-12-24.

| CUT | What | From (§1 location) | Why |
| --- | --- | --- | --- |
| CUT-1 | Proof by measurement that the password check is no slower than before. It was part of the earlier spec's 1.0.0 scope (its R-22 and R-55). A-12 records it as out. | §1.7 A-12 | No goal in §1.3 sets a speed for the password check, and NG-13 leaves a faster one for later. It would need a measuring setup for the old code (C-30). It is not a security or auth requirement. |

### 2.6 Open questions carried forward

_Unresolved §1.6 questions still relevant, plus new ones raised by the PRD._

None is open. Fred answered Q-1 to Q-12 at Gate 1, 2026-12-24, and changed Q-7 the same day (G2-D1). The table is the record. One fact is left for the Architect to find: which CI system supports `ML-DSA` (Q-2).

| ID | Question | Answer | Owner | Affects |
| --- | --- | --- | --- | --- |
| Q-1 | What does the 10% limit compare against where Microsoft.IdentityModel has no equivalent? | Measured and recorded, with no limit. That includes DPoP proof checks (A-1). | Fred | R-26, NFR-1, AC-47 |
| Q-2 | Do the Windows CI machines support `ML-DSA`? If not, is the clear refusal there plus a full test on Linux enough? | Yes, that is enough (A-2) | Architect / Fred | R-7, R-36, AC-1, AC-3, AC-28, AC-31, AC-47, AC-57, AC-59 |
| Q-3 | How much clock difference is allowed? | 60 seconds (A-3) | Fred | R-9, NFR-2, AC-11, AC-16 |
| Q-4 | What about an issuer that does not send `at+jwt`? | The app names that issuer's exact type (A-4) | Fred | R-5, R-10, AC-9, AC-17, AC-30 |
| Q-5 | Does `ML-DSA` need a named choice? | Yes, as `ES512` does (A-5) | Fred | R-5, AC-2, AC-17 |
| Q-6 | Does the library limit key reads caused by unknown key IDs? | Yes, 1 in 5 minutes, the figure in the house attack research (A-6) | Fred | R-21, NFR-2, AC-37 |
| Q-7 | May the library refuse DPoP proofs from outside senders that use an algorithm off the house list? This does not put G-13 at risk: panva's `dpop` 2.2.0 signs proofs with `ES384`, though not with `ES512`, `ML-DSA-65` or `ML-DSA-87` *(its `src/index.ts` lines 43-47 and README example, at main commit `f35362a1b136`, read 2026-12-24 by the coordinating session)*. | Yes. Proofs may use `ES384`, and `ES512` with its named choice. Any other proof is refused, `ML-DSA` included, even with the `ML-DSA` choice made. G2-D1 narrowed the Gate 1 answer, 2026-12-24 (A-7). | Fred | R-23, AC-39, AC-41 |
| Q-8 | How old may a proof be, and can an API require its own nonce? | 60 seconds either way, and no nonce in 1.0.0 (A-8) | PM, set here | R-23, NFR-2, AC-39, AC-41, AC-42 |
| Q-9 | Is there a longest lifetime an app may give a token? | No (A-9) | Fred | R-8, AC-12 |
| Q-10 | With DPoP off, what should an API do with a token that names a holder's key? | Left unspecified by decision, so this is not a gap. No criterion tests it. RFC 9449 §7.2 lets a bearer-only API accept such a token. | Fred | R-22, AC-38 |
| Q-11 | When an API that stated it runs as one copy restarts, must it still know the proofs it accepted before? | No. Its record lasts as long as the process. A shared record is the choice for an API that needs more. | Fred | R-24, AC-44 |
| Q-12 | May an app name more than one outside sign-in provider? | Yes, as G-7 says. Each is named on its own and bound to its own issuer, keys and single algorithm. | Fred | R-17, AC-10 |

**Values the PM set.** Fred accepted these as written at Gate 1, 2026-12-24.

| Value | Why | Where |
| --- | --- | --- |
| The hour in R-19 counts from the last successful read of the issuer's keys | It is the one reading that meets both halves of G-9 | R-19, AC-35 |
| A new key is accepted within 5 minutes of being published, and a returning issuer within 5 minutes | It matches the 5-minute limit in Q-6 | AC-35, AC-36 |
| A new token's type is `at+jwt` when the app states none | A default token must pass the default check | AC-1 |
| Token types are compared exactly, letter case included | The type check is meant to be strict, and an app can name another exact type | AC-9, AC-30 |
| The exact text of the two default password messages | G-18 fixes the style and not the words | AC-51 |

---

## 3. Technical Plan

<!-- OWNER: Architect. No other agent may edit this section. -->

**Status:** ✅ complete

**Facts and how they were checked.** "Coordinator" means a trial run or read by the coordinating session on 2026-12-24. "Source" means read by the Architect on 2026-12-24 at the named tag, through Context7. "Inferred" means nobody has checked it yet, and the named work item does. Microsoft.IdentityModel was read at tag 8.25.0, because 8.26.0 was not available to read.

| ID | Fact | Status |
| --- | --- | --- |
| F-1 | Microsoft.IdentityModel 8.26.0 signs and validates `ES384` and `ML-DSA-65`. It does not create `A256GCM` tokens. Its `ECDH-ES+A256KW` needs a process-wide switch. | Verified, coordinator |
| F-2 | .NET 11 has `Aes.EncryptKeyWrap` and `Aes.TryDecryptKeyWrap`, the RFC 3394 key wrap that `A256KW` needs. The `...Padded` methods beside them are a different algorithm. | Verified, source: `dotnet/runtime` v11.0.0, `Aes.cs` |
| F-3 | `ECDiffieHellman.DeriveKeyFromHash(key, SHA256, prepend, append)` is virtual and hashes `prepend ‖ secret ‖ append`. One round of that is the Concat KDF of RFC 7518 for a 256-bit key. | Method verified, source: same tag. The match to RFC 7518 is inferred; WI-10 tests it with the RFC's own example. |
| F-4 | System.Text.Json can refuse duplicate names (`JsonDocumentOptions.AllowDuplicateProperties`). | Verified, source: same tag |
| F-5 | In Microsoft.IdentityModel, `ValidTypes` compares exactly, letter case included. An audience that differs only by a trailing slash is accepted unless `IgnoreTrailingSlashWhenValidatingAudience` is false. The clock on `TokenValidationParameters` is internal, and `LifetimeValidator` is public. | Verified, source: 8.25.0, `Validators.cs`, `TokenValidationParameters.cs` |
| F-6 | Microsoft.IdentityModel's `ConfigurationManager` keeps its current keys with no time limit while refreshes fail, and its clock is internal. | Verified, source: 8.25.0, `ConfigurationManager.cs` |
| F-7 | `WebApplication` adds `UseAuthentication` and `UseAuthorization` by itself when their services are registered. | Verified, source: `dotnet/aspnetcore` v11.0.0, `WebApplicationBuilder.cs` |
| F-8 | OpenBao 2.7.4 has the key types `ecdsa-p384`, `ecdsa-p521`, `mldsa-65` and `mldsa-87`. Reading a key returns its type, latest version and public keys: PEM for ECDSA, base64 raw bytes for `ML-DSA`. Signing takes `key_version`, `hash_algorithm` and `marshaling_algorithm=jws`. Its storage choices are raft, PostgreSQL and memory. Audit devices come from its config file. | Verified, source: `openbao/openbao` v2.7.4. The two ECDSA type names are inferred from the constants; WI-15 checks them. |
| F-9 | GitHub Actions required reviewers are available on public repositories on every plan. | Verified, GitHub Docs, 2026-12-24 |
| F-10 | `ML-DSA` works in .NET on Linux with OpenSSL 3.5 or later, which `ubuntu-latest` has. For Windows, Microsoft Learn names only preview builds of Windows 11. So `windows-latest` may well not support it. | Linux: documented. Windows: unknown; WI-3 records the answer. |
| F-11 | BenchmarkDotNet 0.15.8 has no named .NET 11 target. | Verified, source: v0.15.8. That it still runs on the host's .NET 11 is inferred; WI-26 checks it. |
| F-12 | `Microsoft.IdentityModel.Dpop` checks a proof's type, algorithm (from an allowlist), `jwk` (EC and RSA only, no private part), signature, method, address, time, `jti`, `ath` and the token's bound key. It compares `typ` and `htm` without regard to letter case. It accepts an age up to its lifetime setting plus its clock setting, and the lifetime is at least 1 second. It needs a replay cache, a nonce, or a statement that replay is handled elsewhere. It catches an exception from that cache and reports it as a failed proof. Its clock can be set. | Verified, source: 8.25.0 (Architect) and dev commit `5441bd5b2272` (coordinator). Not yet confirmed on the 8.26.0 package: WI-17 compiles against it, and WI-18's tests check the behavior. |
| F-13 | That package never caches a proof key's verifier. It verifies with Microsoft.IdentityModel's process-wide `CryptoProviderFactory`, and has no setting for another one. | Verified, source: 8.25.0, `DpopProofValidator.cs` |

### 3.0 Decisions

_Every design decision gets an `AD-n` ID that is unique in the spec and is never renumbered or
reused. A superseded decision stays in the table, with `Superseded by AD-k.` at the start of its
Decision cell. A §1.8 `D-` item is resolved only by a decision whose Resolves cell names it; a
decision that resolves none reads `—` there._

| ID | Decision | Resolves | Alternatives rejected |
| --- | --- | --- | --- |
| AD-1 | Superseded by AD-31. **Two packages.** `ValhallaTech.Security.IdentityModel` (the core) makes and checks tokens, and signs through OpenBao. `ValhallaTech.Security.IdentityModel.AspNetCore` holds the one-step API setup, DPoP and the password rules. Both reference `Microsoft.IdentityModel.JsonWebTokens` directly. They always ship together at the same version. | D-1 | Own packages for OpenBao and DPoP: neither brings a new dependency, so each would add a readme, a coverage floor and a release for nothing. One package: every console app would need ASP.NET Core. |
| AD-2 | **The library makes and opens the encrypted layer itself, on .NET's own crypto** (F-2, F-3, `AesGcm`). It leaves the signed token inside to AD-34 and AD-4. Nothing in the library sets, reads or needs Microsoft.IdentityModel's process-wide switch. The library controls every refusal in AC-19 to AC-25. No cryptographic primitive is written by hand. | D-2, D-3 | Extending Microsoft.IdentityModel's crypto provider: its content key is always 512 bits with `A256KW` *(coordinator, read at 8.25.0)*. Turning the switch on: it changes every other token use in the app's process. Requiring the app to set it: against G-3. |
| AD-3 | Superseded by AD-34. **Microsoft.IdentityModel checks every signed token.** The library first runs a strict form check (AD-8), then lets `JsonWebToken` parse the token once. The token's issuer picks one trusted issuer. `kid` and `alg` together pick one of that issuer's keys. That key has its own fixed `TokenValidationParameters`, with one key, one algorithm, one issuer, the audience, the exact types and no trailing-slash tolerance (F-5). A `LifetimeValidator` applies the app's `TimeProvider` and 60 seconds. Keys use a `CryptoProviderFactory` private to the library, so a change to the global one has no effect. | — | One shared settings object holding all keys: a key could then count for another algorithm or issuer. Checking claims by hand: more code, against C-2. |
| AD-4 | **One path makes every signed token.** The library writes the header and claims with `Utf8JsonWriter`, and then asks the key to sign. A local key signs through Microsoft.IdentityModel's signature provider. An OpenBao key signs over HTTP. | — | `JsonWebTokenHandler.CreateToken`: it signs synchronously, so an OpenBao call would block a thread and could not be canceled (AC-33). Using it for local keys only: two writers that could drift apart. |
| AD-5 | **The API setup uses the library's own small authentication handler, not ASP.NET Core's `JwtBearerHandler`.** The one step is `AddHouseTokenAuthentication`. It registers the `Bearer` scheme as the default, adds authorization, and stops the app at startup when a setting is missing. No `JwtBearerOptions` or `TokenValidationParameters` is exposed, so every attempt in AC-16 has nothing to act on. The checker copies its settings when it is built, so later changes have no effect. | D-4 | `JwtBearerHandler` with the settings re-applied last: another late change or a replaced token handler could still win, and it has no DPoP support. |
| AD-6 | **Direct use has two classes:** `TokenCreator` and `TokenValidator` (§3.3.1). Both take an options object and an optional `TimeProvider`, and both reject bad options when constructed. A refused token is a result, never an exception. | D-4 | Handing out configured Microsoft.IdentityModel objects: the app could then loosen them. |
| AD-7 | **A named choice is one clearly named public member** (list in §3.3.2). All are off by default. An algorithm choice is a property set once for making and once for checking. Private export is a method with `Private` in its name. No other member loosens a rule. | D-6 | One flags enum for all: an outside provider and a token type need values, not flags. A `bool` argument at the call: `true` does not say what was loosened. |
| AD-8 | **Strict form check before any parsing by others.** A token must have 3 or 5 parts, only base64url characters, at most 250,000 characters and a JSON-object header with no duplicate name (F-4). `crit` and `zip` are refused. Every key named in a header is ignored, except as C-9 allows. An encrypted token must carry a `kid` that names one of the app's decryption keys, as a signed token must. | — | Relying on each parser's tolerance: it differs between parsers. Trying every decryption key when `kid` is missing: against the rule for signing keys. |
| AD-9 | **All decryption failures look alike.** `alg`, `enc`, `zip` and `epk` are judged first from the header, with no key work. `epk` must be a P-384 point with 48-byte coordinates that satisfies the curve equation, checked by the library on every platform. A missing or unknown `kid` is one of these failures too. When the key wrap does not open, the library goes on with a random content key, so the failure always comes from the content check. The one message is `The token could not be decrypted.` | — | Stopping at the key wrap: it would separate two kinds of failure in time. Relying on each platform's import check: not established for every platform. |
| AD-10 | **The library has its own source of issuer keys** (§3.2). It finds the key set through the issuer's metadata document. Keys count for less than 60 minutes after the last successful read. A request starts a new read when the keys are 30 minutes old, expired or missing, or when it meets an unknown key ID. Reads start at most once in any 5 minutes for each issuer, whatever the cause, and only one runs at a time. One read may take 10 seconds. There is no last known good set and no background service. A readable empty key set is a valid answer. | D-11 | Microsoft's `ConfigurationManager`: it cannot give the 60-minute limit when the issuer is down, and tests cannot set its clock (F-6). A timer: one more thing to start and stop in direct use, with no gain. |
| AD-11 | **OpenBao is called with plain `HttpClient`,** for two requests only: read a key and sign. The app supplies a function that returns its current OpenBao token, for example from the file an OpenBao Agent keeps fresh. The library never holds a lasting credential. Key details are kept for 5 minutes. When OpenBao refuses the kept version, the library reads the key again and tries once more. A published key set is always read fresh. Each key version's `kid` is its RFC 7638 thumbprint, so a rotation gives a new `kid`. The address must be `https`, or `http` on the same machine. | D-5 | VaultSharp 1.17.5.1: no stable release since 2024-09-18, made for another server, and it would cover two calls. Built-in sign-in methods: each is a lasting credential and more code, and OpenBao Agent already does it. |
| AD-12 | Superseded by AD-30. **The DPoP check is written from RFC 9449 and stays internal to the AspNetCore package.** It runs in this order: access token, bound key, proof form, proof signature, method and address, token hash, age, then the record of used proofs. The record comes last, so only a request that is valid in every other way can write to it. The keys of proofs are never cached. The few form-check files it shares with the core are compiled into both packages. | — | A public proof checker in the core: public surface that no criterion needs. Sharing internals across packages: it ties their versions together. Microsoft's own package: see G2-1. |
| AD-13 | **The app supplies the shared record through one small interface,** `IDPoPProofRecord.TryAddAsync(proofId, keepFor)`. It must add the entry only if it is absent, in one atomic step, and say whether it did. `proofId` is the SHA-256 of the key thumbprint and `jti`. `keepFor` is always 180 seconds, which covers the longest valid use plus 60 seconds of clock difference between copies. The readme shows a Valkey version. For one copy, `RunsAsOneCopy` uses a record in memory. | D-7 | `IDistributedCache` and `HybridCache`: neither has an atomic add-if-absent. Shipping a Valkey or SQL store: it forces a client library on every app. |
| AD-14 | **When the record of used proofs fails or takes more than 2 seconds, the API answers 503.** The endpoint does not run. | — | 401: it tells the caller that its token or proof is bad, and operators would not see an outage. |
| AD-15 | **`ML-DSA` support is asked of .NET each time,** through an internal setting on both options classes that defaults to `MLDsa.IsSupported`. The AC-3 test turns it off where the machine does support `ML-DSA`. Unsupported keys in an issuer's key set are left out, and the other keys still work. | — | A process-wide test switch: tests that run at the same time would disturb each other. |
| AD-16 | Superseded by AD-32. **BenchmarkDotNet measures speed in its own workflow,** `speed.yml`, on `windows-latest` and `ubuntu-latest`, on the release commit and never on pull requests. Both sides run in one session with the same key and claims. Each operation also measures Microsoft.IdentityModel against itself. If that control ratio is outside 0.97 to 1.03, the run is void and repeated. A run is judged void by its control only, never by its result. After 3 void runs, the operator uses a quiet machine and records which one. A valid run over 1.10 fails. | D-8 | Repeating until a run passes: it hides a real slowdown. A hand-made timer: BenchmarkDotNet already handles warm-up and outliers. A limit on every pull request: too noisy on shared machines. |
| AD-17 | **The panva tests run inside `dotnet test`.** The integration tests start one Node process running `test/interop/interop.mjs` and exchange one JSON line per request. `package-lock.json` pins `jose` and `dpop`. The test project's build runs `npm ci --ignore-scripts` when the lock file changes. `test/interop/.node-version` pins Node 26.15.1. On Windows it made `ML-DSA-65` and `ML-DSA-87` signatures through WebCrypto *(coordinator, 2026-12-24)*. That is untried on Linux and through panva/jose (A-14), and WI-5 checks both. A missing Node fails the tests and never skips them. | D-9 | A separate Node test run: AC-57 needs these results in the same suite. The runner's own Node: versions 22 and 24 were not tried. |
| AD-18 | **Tests run OpenBao's own program on both systems.** A fixture downloads the 2.7.4 archive from its GitHub release, checks it against the SHA-256 values kept in `test/openbao/openbao.json`, and starts a one-node server with raft storage in a temporary folder and an audit file set in its config. A wrong hash or a failed download fails the tests. | D-10 | A container: Windows runners do not run Linux containers. OpenBao's dev mode: it loses its keys on a restart, which AC-33 needs. |
| AD-19 | **The support statement is `docs/algorithm-support.md`,** one table with a row for each algorithm, operation and system: yes or no, and the names of the tests behind it. It is also packed in the core package and attached to the GitHub release. A release check compares it with both sets of test results (AC-59). | D-12 | A table in the readme: harder to check. A generated file: more code than the table. |
| AD-20 | **Build layout.** One `.slnx` file. `global.json` pins SDK 11.0.101 within 11.0 and selects Microsoft.Testing.Platform. The root `Directory.Build.props` sets `net11.0`, `LangVersion` 15, nullable, XML docs, warnings as errors, `AnalysisLevel` 11.0, all security analyzers, and an audit of all packages at level High. Versions live in `Directory.Packages.props`. No warning is turned off for a whole project. Folders, projects and the solution take the new names. | D-13 | Leaving `LangVersion` to the SDK: AC-56 reads the evaluated value. Per-project settings: they drift. A formatter check: out of scope (NG-13). |
| AD-21 | **Release.** The feed is `https://nuget.pkg.github.com/IronSloth/index.json`. Fred or an agent starts `release.yml` by hand on the release commit. Its `gates` job checks the records of AC-55. Its `publish` job then waits in the GitHub environment `nuget-private` for Fred, and pushes the exact packages that CI built and tested. Only that job can write packages, with the workflow's own token. The security approval is the commit status `release/security-review`. Every action is pinned by commit hash. | D-13 | A pushed tag as the trigger: it exists before Fred's yes. Building again when publishing: those files would not be the tested ones. A personal access token: a lasting secret. |
| AD-22 | **Coverage** comes from `coverlet.MTP` as Cobertura files. `build/Test-Coverage.ps1` merges the files of all test projects by source line, and fails when either package is below 80.0%. A made-up 79.9% report is kept beside it and must fail. | D-13 | A floor in the coverage tool: it cannot be given a made-up report. A rising floor: more process than needed (C-30). |
| AD-23 | **Renovate** proposes updates for NuGet, npm, GitHub Actions, the SDK, Node and the OpenBao test download. GitHub's Dependabot alerts deliver advisories. The .NET SDK stays below 12. | D-13 | Dependabot updates: they do not cover the OpenBao download. |
| AD-24 | **Tests move from FluentAssertions 6.12.2 to AwesomeAssertions at its latest stable version,** 9.6.0 *(NuGet, read 2026-12-24)*. Fred decided this on 2026-10-25. No project references FluentAssertions. | — | — (Fred's decision). |
| AD-25 | **Test stack.** xUnit v3 on Microsoft.Testing.Platform, Moq, AwesomeAssertions and `coverlet.MTP`. There are three projects: a `.Tests` project for the unit tests of each package, and `ValhallaTech.Security.IdentityModel.IntegrationTests` for hosts, Node and OpenBao. New test methods are named `Should_…_When_…`. Kept tests keep their names. Every acceptance test's display name starts with its IDs, such as `AC-7 T-3: …`, because test result files hold that name. It also carries `[Trait("AC", "AC-7")]`. AutoFixture and `System.IdentityModel.Tokens.Jwt` are dropped. | — | Staying on xUnit 2: NuGet marks it deprecated, so AC-64 fails. One test project: it mixes fast tests with hosts and downloads. |
| AD-26 | **Order of work in a chain.** One pull request per chain, except that chain C's stubs come with chain A, and chain G takes two. Commits go in this order: stubs, then one commit of failing tests, then the implementation. The tests commit has the subject `test(WI-n): …` and the line `Chain: A`. After it, nobody amends, rebases or squashes, and pull requests merge with merge commits. `build/Test-TestFirst.ps1` reads `build/test-first.json`, checks out each tests commit in a temporary worktree and runs its tests (AC-67). | — | Reading pull request times from GitHub: the commits already show the order. |
| AD-27 | **Release and repository checks are one Pester file,** `build/tests/Release.Tests.ps1`, with one test per criterion and three tags: `Repo` runs in CI after packing, `Gate` before publishing, `Published` after. | — | xUnit tests: every `dotnet test` would then need GitHub access and packed files. |
| AD-28 | **Password rules.** The one step is `AddExtendedPasswordRules` on `IdentityBuilder`. One internal rule set decides whether settings are valid, for the startup check, the validator and the form tag. An app replaces the messages by deriving from `ExtendedIdentityErrorDescriber` and calling ASP.NET Identity's own `AddErrorDescriber`. | — | Message templates in the options, or translations in the package: not how ASP.NET Identity does it. |
| AD-29 | **Readme examples are copies of tested code.** Each C# block sits under an `<!-- example: id -->` comment. The same code sits in a marked region of a test. One test compares every block with its region, and the test around the region runs it. | — | Extracting and compiling readme blocks during the test run: more tooling for the same proof. |
| AD-30 | **`Microsoft.IdentityModel.Dpop` checks the proof (C-12, G2-D1). The library adds only what it does not do,** as internal code in the AspNetCore package. The order is:<br>1. The library checks the access token, requires `cnf.jkt`, requires exactly one `DPoP` header, and runs AD-8's form check on the proof.<br>2. The package checks the proof. Every setting is stated: `ES384`, plus `ES512` when the app made that choice; lifetime 1 second; clock 60 seconds; at most 8,192 bytes; the app's clock; and `ReplayProtectionHandledExternally`.<br>3. The library refuses a proof whose `iat` is over 60 seconds ago. The package's own limit is then 61 (F-12). Its limit for a proof from the future is already 60.<br>4. The library calls the record of used proofs (AD-13), last. A failure there is seen directly and gives AD-14's 503.<br>**Process-wide crypto factory (F-13).** With DPoP on, the app does not start if that factory was replaced or given a custom provider, and a proof is refused if that happens later. This keeps C-5.<br>The form-check file is compiled into both packages. | G2-1, answered by Fred in G2-D1 | Plugging the record in as the package's replay cache: it runs before the stricter age check, gets the bare `jti` without the key, and hides an outage as a bad proof. Passing the package a shifted clock to get 60 seconds: hard to follow. Checking the signature a second time with a private factory: it repeats what the package does. |
| AD-31 | Supersedes AD-1. **Two packages,** split as in AD-1: the core, and the AspNetCore package with the one-step API setup, DPoP and the password rules. Both reference `Microsoft.IdentityModel.JsonWebTokens` directly, and the AspNetCore package also references `Microsoft.IdentityModel.Dpop`. The Microsoft.IdentityModel packages always have the same version and move together. The library's two packages always ship together at the same version. | D-1 | Own package for DPoP: it would spare bearer-only APIs one small package from a family they already have, at the cost of a readme, a coverage floor and a release. Own package for OpenBao: it brings no dependency. One package: every console app would need ASP.NET Core. |
| AD-32 | Supersedes AD-16. **BenchmarkDotNet measures speed in its own workflow,** `speed.yml`, on `windows-latest` and `ubuntu-latest`, never on pull requests. Both sides run in one session with the same key and claims, and each operation also measures Microsoft.IdentityModel against itself as a control.<br>**A run is void for a system** when any of its control ratios is outside 0.97 to 1.03, or when it left no report. The result never makes it void.<br>**The first valid run counts, pass or fail.** Each report names the code it measured: a hash of `src/`, `perf/`, `Directory.Packages.props` and `global.json`. The AC-47 check reads every `speed.yml` run for the release's hash, takes the earliest valid one for each system, and ignores later ones. So a repeat, or a new commit with the same code, cannot replace a failed result. Only a change to the code can.<br>A void run is repeated. After 3 void runs for a system, the release halts and Fred decides about another machine. A run made outside `speed.yml` never counts, because nothing records how often it was repeated. | D-8 | AD-16's rule: it did not say which valid run counts, so a repeat could have replaced a failure. Taking the best or the average of several runs: it invites repeats. A hand-made timer: BenchmarkDotNet already handles warm-up and outliers. A limit on every pull request: too noisy on shared machines. |
| AD-33 | **Contradicting settings are an error, and unusual input gets the strictest result.** The library never picks a winner and never ignores a value silently. The table of E-1 to E-19 in §3.3.1 is the full list, and each row has a test. A case that is not listed there halts the item, and the answer is added to the table. | — | A stated order of precedence between settings: an app could then run under a weaker rule than its author believes. |
| AD-34 | Supersedes AD-3. **Microsoft.IdentityModel checks every signed token.** The library first runs a strict form check (AD-8), then lets `JsonWebToken` parse the token once. The token's issuer picks one trusted issuer. **`kid` alone picks at most one of that issuer's keys, and the token's `alg` must equal that key's one algorithm.** When two or more keys in an issuer's published key set share a `kid`, every key with that `kid` is left out, and the other keys still work (Fred, 2026-12-24). Every entry that has a `kid` counts when looking for repeats, before any other rule leaves keys out: off-list keys, keys for encryption and keys that cannot be read count too. IDs are compared exactly, letter case included. Issuers never affect each other.<br>The picked key has its own fixed `TokenValidationParameters`, with one key, one algorithm, one issuer, the audience, the exact types and no trailing-slash tolerance (F-5). A `LifetimeValidator` applies the app's `TimeProvider` and 60 seconds. Keys use a `CryptoProviderFactory` private to the library, so a change to the global one has no effect. | — | AD-3's rule, picking by `kid` and `alg` together: one key ID could then stand for two keys. Looking for repeats only among usable keys: a repeated ID would then count or not depending on the app's choices. One shared settings object holding all keys: a key could then count for another algorithm or issuer. Checking claims by hand: more code, against C-2. |

#### Pillar trades

_Each decision that accepts one pillar being worse to make another better. The pillars, highest first, are security, performance, UX, scalability. A gain in a lower pillar never justifies weakening a higher one, so the pillar given up always ranks below the pillar gained, unless Fred has approved that trade in his own words and the spec records his words, the date and the pillar given up (`CLAUDE.md`, *The four pillars*). A row that gives up a higher pillar cites that record in Why. Never propose such a row without that record. Write `None.` when the plan makes no trade._

| AD | Pillar given up | Pillar gained | Why |
| --- | --- | --- | --- |
| AD-5 | UX | Security | A developer loses `JwtBearerOptions` and its events. In return, no later setting can undo a rule. |
| AD-8 | UX | Security | A sender must put a `kid` on an encrypted token. In return, one named key is used and never a guess. |
| AD-9 | UX | Security | A developer sees one message for every decryption failure. |
| AD-10 | Performance | Security | Keys are read about every 30 minutes instead of every 12 hours, so a withdrawn key stops working sooner. |
| AD-14 | UX | Security | A caller gets 503 while the record is down, instead of being let in unchecked. |
| AD-30 | Performance | Security | A proof is parsed by the library as well as by the package, for the stricter form and age checks. |
| AD-30 | UX | Security | An app that changes the process-wide crypto factory cannot turn DPoP on. In return, that change cannot weaken a proof check. |
| AD-34 | UX | Security | When an issuer publishes a key ID twice, tokens signed with those keys are refused until the issuer fixes its key set. |

### 3.1 Affected systems & repos

| System / repo | Nature of change | Owner domain |
| --- | --- | --- |
| `src/ScottBrady.IdentityModel` → `src/ValhallaTech.Security.IdentityModel` | Renamed. Every old source file is removed. New: keys, making, checking, encryption, issuer keys, OpenBao signing. | `backend` (rename), `identity` (code) |
| `src/ScottBrady.IdentityModel.AspNetCore` → `src/ValhallaTech.Security.IdentityModel.AspNetCore` | Renamed. New: one-step API setup, and DPoP on top of `Microsoft.IdentityModel.Dpop`, a new dependency. Password rules repaired. | `backend` (rename), `identity` (code) |
| `test/` | Old project split and moved to the AD-25 stack. New `test/interop/` (Node) and `test/openbao/`. | `tests` |
| `samples/`, root `icon.png`, `ScottBrady.IdentityModel.sln` | Removed. | `backend` |
| `perf/ValhallaTech.Security.IdentityModel.Benchmarks` | New speed measurements. | `backend` |
| Root build files | `.slnx`, `global.json`, `Directory.Build.props`, `src/Directory.Build.props`, `Directory.Packages.props`. | `backend` |
| `.github/workflows/`, `build/`, `renovate.json` | `dotnetcore.yml` becomes `ci.yml`. `codeql-analysis.yml` moves to .NET 11. New `speed.yml` and `release.yml`. | `ci` |
| `README.md`, `src/*/README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/algorithm-support.md` | New or rewritten. | `docs` |
| GitHub settings on `IronSloth/IdentityModel-Supa` | Private vulnerability reporting, Dependabot alerts, Renovate, the `nuget-private` environment. | Unmapped (Fred) |

**The code today** *(read 2026-12-24)*. The core project targets `net8.0` and `net9.0`, and holds only EdDSA code, encoders and helpers, so nothing in it is kept. The AspNetCore project targets `net6.0`, `net8.0` and `net9.0`, and holds three files, all password rules, all kept. `assets/valhallatech-logo.png` is already in the repository. There is no `global.json`, no shared build file and no changelog.

### 3.2 Data changes

There is no database. The library keeps three things in memory, for the life of the process:

| What | Key | Kept for |
| --- | --- | --- |
| Issuer keys (AD-10) | Issuer | Trusted for less than 60 minutes after the last successful read |
| OpenBao key details, public parts only (AD-11) | Key name | 5 minutes |
| Used proofs, with `RunsAsOneCopy` (AD-13) | Proof ID | 180 seconds |

An app's shared record stores the proof ID, for 180 seconds. The ID is a hash and holds no personal data.

**How issuer keys are read (AD-10).** One internal function decides, from the clock and two times: the last successful read and the start of the last read.

| Keys | Last read started | A request then |
| --- | --- | --- |
| Under 30 minutes old, `kid` known | any | uses them |
| 30 to under 60 minutes old, `kid` known | 5 minutes ago or more | uses them, and starts a read without waiting |
| 30 to under 60 minutes old, `kid` known | under 5 minutes ago | uses them |
| Under 60 minutes old, `kid` unknown | 5 minutes ago or more | starts a read and waits for it |
| 60 minutes old or more, or never read | 5 minutes ago or more, or never | starts a read and waits for it |
| `kid` unknown, or keys expired or missing | under 5 minutes ago, finished | refuses the token |
| `kid` unknown, or keys expired or missing | under 5 minutes ago, still running | waits for that read |

A read fetches the metadata document and then the key set, both over `https`, with no redirects, at most 1 MB each. The document's `issuer` must equal the configured issuer exactly. Anything else is a failed read. When two or more keys in the set share a `kid`, every key with that `kid` is left out, whatever its algorithm, kind or use, and the other keys still work (AD-34). In the table above, a `kid` whose keys were left out is unknown. An unchanged key keeps its object between reads.

### 3.3 API & contract changes

Everything here is new or breaking. Nobody uses this fork yet (NG-11), so the changelog is the only migration help.

#### 3.3.1 Public surface

Namespace `ValhallaTech.Security.IdentityModel`, in the core package:

```csharp
public static class SigningAlgorithms { ES384, ES512, MLDsa65, MLDsa87 }        // string constants

public abstract class TokenKey : IDisposable                                    // internal constructor
{
    string Algorithm { get; }
    ValueTask<string> ExportPublicJwkAsync(CancellationToken ct = default);
    ValueTask<string> ExportPrivateJwkAsync(CancellationToken ct = default);    // named choice
    static ValueTask<string> ExportPublicKeySetAsync(IEnumerable<TokenKey> keys, CancellationToken ct = default);
}

public abstract class SigningKey : TokenKey                                     // internal constructor
{
    static SigningKey Generate(string algorithm = SigningAlgorithms.ES384);
    static SigningKey FromECDsa(ECDsa key, string algorithm = SigningAlgorithms.ES384, string? keyId = null);
    static SigningKey FromMLDsa(MLDsa key, string? keyId = null);
    static SigningKey FromJsonWebKey(JsonWebKey key);
}
public sealed class OpenBaoSigningKey : SigningKey { OpenBaoSigningKey(OpenBaoOptions options, TimeProvider? timeProvider = null); }
public sealed class OpenBaoOptions { Uri? Address; string? KeyName; string MountPath = "transit";
    Func<CancellationToken, ValueTask<string>>? GetToken; HttpMessageHandler? BackchannelHttpHandler; }

public sealed class DecryptionKey : TokenKey
{
    static DecryptionKey Generate();
    static DecryptionKey FromECDiffieHellman(ECDiffieHellman key, string? keyId = null);
    static DecryptionKey FromJsonWebKey(JsonWebKey key);
}
public sealed class EncryptionKey
{
    static EncryptionKey FromECDiffieHellman(ECDiffieHellmanPublicKey key, string? keyId = null);
    static EncryptionKey FromJsonWebKey(JsonWebKey key);
}

public sealed class TokenCreator
{
    TokenCreator(TokenCreatorOptions options, TimeProvider? timeProvider = null);
    Task<string> CreateSignedAsync(TokenDescription token, CancellationToken ct = default);
    Task<string> CreateEncryptedAsync(TokenDescription token, EncryptionKey recipient, CancellationToken ct = default);
}
public sealed class TokenCreatorOptions { string? Issuer; SigningKey? SigningKey; bool AllowES512; bool AllowMLDsa; }
public sealed class TokenDescription { string? Audience; string? Subject; TimeSpan? Lifetime; string TokenType = "at+jwt";
    IDictionary<string, object> Claims; }

public sealed class TokenValidator
{
    TokenValidator(TokenValidatorOptions options, TimeProvider? timeProvider = null);
    Task<TokenCheckResult> CheckAsync(string token, CancellationToken ct = default);
}
public class TokenValidatorOptions { string? Issuer; string? Audience; bool AllowES512; bool AllowMLDsa; string? TokenType;
    ICollection<OutsideProvider> OutsideProviders; ICollection<JsonWebKey> IssuerKeys; ICollection<DecryptionKey> DecryptionKeys;
    string? MetadataAddress; HttpMessageHandler? BackchannelHttpHandler; }
public sealed class OutsideProvider { OutsideProvider(string issuer, string algorithm);
    string Issuer; string Algorithm; string? TokenType; ICollection<JsonWebKey> Keys; string? MetadataAddress; }
public sealed class TokenCheckResult { bool IsValid; ClaimsIdentity? Identity; string? Error; bool IssuerUnavailable; }
```

Namespace `ValhallaTech.Security.IdentityModel.AspNetCore`, in the AspNetCore package:

```csharp
public static class TokenAuthenticationExtensions
{ static AuthenticationBuilder AddHouseTokenAuthentication(this IServiceCollection services, Action<TokenAuthenticationOptions> configure); }
public sealed class TokenAuthenticationOptions : TokenValidatorOptions { DPoPOptions? DPoP; }        // null means off
public sealed class DPoPOptions { Func<IServiceProvider, IDPoPProofRecord>? SharedProofRecord; bool RunsAsOneCopy; }
public interface IDPoPProofRecord { ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct); }

// ….AspNetCore.Identity
public class ExtendedPasswordOptions : PasswordOptions { int? MaxLength; int? MaxConsecutiveChars; }  // kept
public class ExtendedPasswordValidator<TUser> { ExtendedPasswordValidator(IdentityErrorDescriber? errors = null); }  // kept, new constructor
public class ExtendedIdentityErrorDescriber : IdentityErrorDescriber
{ virtual IdentityError PasswordTooLong(int maxLength); virtual IdentityError TooManyConsecutiveCharacters(int maxConsecutiveChars); }
public static class ExtendedPasswordExtensions
{ static IdentityBuilder AddExtendedPasswordRules(this IdentityBuilder builder, Action<ExtendedPasswordOptions> configure); }

// ….AspNetCore.TagHelpers
public class NewPasswordTagHelper : InputTagHelper                                                    // kept
```

**Behavior that the signatures do not show**

- **Keys.** The default key ID is the RFC 7638 thumbprint. A JWK's `alg` must match its kind. `use`, when present, must be `sig` for signing and `enc` for encryption. An issuer's P-384 or P-521 key with no `alg` gets the one algorithm of its curve. RSA keys count only for an outside provider, at 3072 bits or more. A key object the app passes in stays the app's to dispose.
- **Making.** Issuer, audience and signing key are required. `iss`, `aud`, `sub`, `iat` or `exp` in `Claims` is a clear error that names the claim, and no token is made. `nbf` (a whole number of seconds) and `jti` (text that is not blank) may be set there, and any other value for them is a clear error too. A lifetime of zero or less, and an empty token type, are clear errors.
- **Checking.** `CheckAsync` throws only for a null argument or a cancellation. `Identity` is null when the token is refused. `Error` never holds claim values, and there is never an inner exception. `IssuerUnavailable` is true whenever the last read of the issuer's keys failed, also for an accepted token. Claim names are kept as they are in the token.
- **Issuer keys.** When `IssuerKeys` or `Keys` holds a key, that issuer is never contacted. Otherwise the metadata address is the issuer followed by `/.well-known/openid-configuration`, or `MetadataAddress`.
- **API answers.** Every refusal is 401 with an empty body and the same headers for the same scheme: `Bearer error="invalid_token"`, or with DPoP on, `DPoP error="invalid_token", algs="…"` or `DPoP error="invalid_dpop_proof", algs="…"`. A request with no token gets the scheme with no error. The reason goes to the app's log and never holds the token.
- **DPoP.** `algs` lists `ES384`, and `ES512` when `AllowES512` is set. `ML-DSA` proofs are always refused, also when `AllowMLDsa` is set (A-7). None of the package's own types is part of the public surface. The proof's address is compared with the request's scheme, host, port and path, without the query. An API behind a proxy must set up ASP.NET Core's forwarded headers. The readme says so.
- **Password settings.** The form tag checks its settings in `Process`. The validator checks them on each call.

**Combinations and unusual input (AD-33).** "Error" is a clear error: the object is not built, the app does not start, or no token is made. "Refused" is as in §2.3. The last column names the item that tests the row.

| ID | Case | Result | Tested in |
| --- | --- | --- | --- |
| E-1 | Both `SharedProofRecord` and `RunsAsOneCopy` are set | Error naming both | WI-18 |
| E-2 | `SharedProofRecord` returns null | Error naming `SharedProofRecord`, at startup | WI-18 |
| E-3 | DPoP is on, and the token comes from an outside provider | The same DPoP rules apply | WI-18 |
| E-4 | DPoP is on, and the token's `cnf` or `jkt` is not of the right kind | Refused | WI-18 |
| E-5 | A reserved claim, or a wrong `nbf` or `jti`, in `Claims` | Error naming the claim | WI-6 |
| E-6 | A lifetime under 1 second, or too long to write as a time | Error containing `lifetime`. A part of a second is cut off. | WI-6 |
| E-7 | One issuer is named twice, as main issuer or outside provider | Error naming the issuer | WI-6 |
| E-8 | Keys given directly and a `MetadataAddress` for the same issuer | Error naming both settings | WI-6 |
| E-9 | An address to read keys from that is not `https` | Error naming the setting | WI-6 |
| E-10 | A key given directly that could not be used, holds a private part, or repeats a key ID | Error naming the key ID. In a published key set, a key that could not be used or holds a private part is left out instead. When a `kid` repeats there, every key with that `kid` is left out, whatever its algorithm, kind or use, and the other keys still work (AD-34). | WI-6 |
| E-11 | A signing or decryption key without its private part; an empty key ID; an outside provider with another algorithm than `RS256` or `PS256`; two keys with one ID in an exported key set | Error naming the key or the value | WI-6, WI-10 |
| E-12 | A published key whose key ID is missing, empty or not text, or with `key_ops` that leave out `verify` | Left out. A key with no usable ID repeats nothing. One left out for its `key_ops` still counts as a repeat of its `kid` (AD-34). | WI-6 |
| E-13 | More than one `Authorization` header, or the one step called twice | Refused; error | WI-6 |
| E-14 | `nbf` is later than `exp` | Refused | WI-6 |
| E-15 | An encrypted token when no decryption key is set, or whose `cty` is missing or not `JWT` | Refused, with the one decryption message | WI-10 |
| E-16 | An encrypted token with `apu` or `apv` | Both go into the key derivation, as RFC 7518 says. A malformed one is refused with the one decryption message. | WI-10 |
| E-17 | A recipient key that holds a private part; two decryption keys with one ID | Error naming the key ID | WI-10 |
| E-18 | OpenBao settings that are missing, or an address AD-11 does not allow | Error naming the setting | WI-15 |
| E-19 | The app's function returns no OpenBao token, or OpenBao returns a signature of the wrong form or length | Error containing `OpenBao` | WI-15 |

#### 3.3.2 Named choices and ordinary settings (AC-2, AC-17)

| Named choice | Member |
| --- | --- |
| `ES512` | `TokenCreatorOptions.AllowES512`, `TokenValidatorOptions.AllowES512` |
| `ML-DSA` | `TokenCreatorOptions.AllowMLDsa`, `TokenValidatorOptions.AllowMLDsa` |
| Outside RSA provider | `TokenValidatorOptions.OutsideProviders`, one `OutsideProvider` each, with `RS256` or `PS256` |
| An issuer's own exact token type | `TokenValidatorOptions.TokenType`, `OutsideProvider.TokenType`. Null means `at+jwt` or `application/at+jwt`. |
| Private key export | `TokenKey.ExportPrivateJwkAsync` |

**Ordinary settings:** every other public property in §3.3.1, and the properties that `ExtendedPasswordOptions` inherits. None of them loosens a token rule. `RunsAsOneCopy` is the statement that C-11 asks for.

#### 3.3.3 Members that take a signing or checking key (AC-14)

`SigningKey.FromECDsa`, `SigningKey.FromMLDsa`, `SigningKey.FromJsonWebKey`, `TokenCreatorOptions.SigningKey`, `TokenValidatorOptions.IssuerKeys`, `OutsideProvider.Keys` and `TokenKey.ExportPublicKeySetAsync`. None takes text or bytes. Encryption keys enter only through `DecryptionKey`, `EncryptionKey`, `CreateEncryptedAsync` and `DecryptionKeys`.

**Values in AC-4 that no member can express.** Key wrap and content encryption are never parameters. They can appear only as the `alg` of a recipient JWK, which `EncryptionKey.FromJsonWebKey` refuses. RSA, OKP and symmetric keys can enter only as a JWK, which every `FromJsonWebKey` refuses with the `alg` in the message.

#### 3.3.4 Fixed names, strings and paths

| Needed by | Value |
| --- | --- |
| AC-3, seam | Internal property `MLDsaIsSupported` on `TokenCreatorOptions` and `TokenValidatorOptions` |
| AC-19, seam | A test class derived from `ECDiffieHellman` that counts calls to its derive methods, passed to `DecryptionKey.FromECDiffieHellman` |
| AC-44, AC-45 | Names in the error, when neither or both are set: `SharedProofRecord` and `RunsAsOneCopy`. Time limit: 2 seconds. Status: 503. |
| AC-52 | Package IDs: `ValhallaTech.Security.IdentityModel` and `ValhallaTech.Security.IdentityModel.AspNetCore`. Logo: `assets/valhallatech-logo.png`, packed as `icon.png`. Copyright: `Copyright 2026 (c) ValhallaTech. Portions Copyright 2022 (c) Scott Brady`. |
| AC-53 | The first two lines of each kept upstream file, in `src/` and `test/`: `// Portions Copyright 2022 (c) Scott Brady, licensed under the Apache License, Version 2.0.` and `// Modified by ValhallaTech: this file was changed from the original.` The check looks for the second line. |
| AC-55 | CI workflow `ci.yml` with jobs `test-windows` and `test-linux`. Commit status `release/security-review`. Environment `nuget-private`. Publish job `publish` in `release.yml`. |
| AC-57 | Each integration test run writes `platform.json`: system, runtime version, and whether it supports `ML-DSA-65` and `ML-DSA-87` |
| AC-58 | The check's own source file: `build/tests/Release.Tests.ps1` |
| AC-59 | `docs/algorithm-support.md` |
| AC-60 | Example IDs: `direct-use`, `api-setup`, `choice-es512`, `choice-mldsa`, `choice-outside-provider`, `choice-token-type`, `choice-private-export`, `encrypted-tokens`, `openbao-signing`, `dpop-shared-record`, `dpop-one-copy`, `dpop-caller`, `password-rules` |

**Changelog phrases (AC-62).** A topic is found when every phrase in its row is under the `1.0.0` heading, ignoring case.

| Topic | Phrases |
| --- | --- |
| New package IDs and namespaces | `ValhallaTech.Security.IdentityModel`, `namespaces` |
| .NET 11 only | `.NET 11 only` |
| EdDSA removed | `EdDSA`, `ExtendedJsonWebKeyConverter`, `ExtendedCryptoProvider` |
| Helpers removed | `Base16`, `Base62`, `byte array`, `stream` |
| House algorithms | `only the house algorithms` |
| Public keys | `public material only` |
| Password settings | `invalid password settings`, `0` |
| Password messages | `password messages` |
| Passwords of spaces | `made only of spaces` |
| Null arguments | `ArgumentNullException` |

**Password tests that change (AC-50).** Every password test at commit `040afc1` stays, with its name. These change:

| Test | Change | Reason |
| --- | --- | --- |
| `HasConsecutiveCharacters_WhenPasswordIsNullOrWhitespace_ExpectArgumentNullException` | The empty and one-space rows now expect `false` | R-29 |
| `ValidateAsync_WhenExtendedPasswordOptionsAndPasswordIsNotTooLong_ExpectSuccess` | The −1 and 0 rows now expect an exception | R-28 |
| `ValidateAsync_WhenExtendedPasswordOptionsAndMaxConsecutiveCharactersValid_ExpectSuccess` | The −1 and 0 rows now expect an exception | R-28 |
| `ValidateAsync_WhenExtendedPasswordOptionsAndPasswordIsTooLong_ExpectError`, and the 3 and 4 rows of `…PasswordIsNotTooLong_ExpectSuccess` | The settings also state a required length of 1 | R-28: a maximum below the required length is now invalid |
| `ctor_WhenOptionsAccessorIsNull_ExpectNullOptions`, `ctor_WhenOptionsAccessorReturnsNullIsNull_ExpectNullOptions` | They now expect an argument error | R-40 |

#### 3.3.5 Breaking changes

- Package IDs, assembly names and namespaces.
- Every public type of the old core package is gone.
- .NET 11 is the only target.
- Invalid password settings throw. The messages are reworded. Passwords made only of spaces give a result.
- Null arguments throw at once.

### 3.4 Work items

_Every work item carries exactly one domain tag from:_
`frontend` `backend` `database` `redis` `security` `identity` `openfga` `docker` `tests` `ci` `docs` `harness` `agents` `skills`

_`harness`, `agents` and `skills` are for specs on the `~/.claude` repo only._

_Production source and its tests are separate items: the component is `frontend`, its spec is
`tests`, the workflow job that runs it is `ci`._

**Rules for every item**

- "Core" is `src/ValhallaTech.Security.IdentityModel`. "Web" is `src/ValhallaTech.Security.IdentityModel.AspNetCore`.
- A stubs item adds the public members of §3.3.1 and the internal units of §3.7 that its chain needs. They return a neutral value, never throw, and have their XML docs. It builds with 0 warnings.
- A tests item is done when every test it adds compiles, runs and fails on its own assertion, apart from the guards in §3.7. It also adds the unit tests for the chain's internal units. Every table test checks its control token first, so a stub that refuses everything still fails.
- An implementation item is done when those tests pass on Windows and on Linux with no edit to any test.
- "Red" and "green" below mean exactly that.

##### Foundation

#### WI-1 — Remove the old parts, rename, and move to .NET 11

- **domain:** `backend`
- **depends-on:** none
- **decisions:** AD-20, AD-31
- **satisfies:** AC-52, AC-53, AC-56, AC-58, AC-63
- **change:**
  - Remove `samples/`, every source file of the old core project, the root `icon.png`, the old `.sln`, and the packages `BouncyCastle.Cryptography` and `SecurityCodeScan.VS2019`. Check that `specs/net10-four-pillar-hardening.md` is gone (§3.5).
  - Rename both projects, their folders and the namespaces of the three kept password files. Add the notice lines (§3.3.4).
  - Add the build files of AD-20, and package details, icon and license in `src/Directory.Build.props`, at version 1.0.0.
  - Fix what the analyzers report in the kept files, without changing behavior.
- **done when:** `dotnet build -c Release` of both projects gives 0 warnings. `dotnet pack` gives the two packages of AC-52. `git ls-files samples` gives nothing. A probe copy with the two defects of AC-63 reports `CA5351` and `CS1591`.

#### WI-2 — Move the kept tests to .NET 11, xUnit v3 and AwesomeAssertions

- **domain:** `tests`
- **depends-on:** WI-1
- **decisions:** AD-20, AD-24, AD-25
- **satisfies:** AC-56, AC-57
- **change:**
  - Delete the tests of the removed code. Create the three test projects of AD-25. Move the two password test files to the `.Tests` project of Web, with their notice lines and test names.
  - Replace FluentAssertions with AwesomeAssertions 9.6.0, or a later stable version if there is one that day.
  - Add `PlatformReportTests`, which writes `platform.json` (§3.3.4).
- **done when:** `dotnet test -c Release` passes with 0 failed and 0 skipped, and every kept password test ran under its old name. No project references FluentAssertions: `git grep -n FluentAssertions -- src test Directory.Packages.props` finds nothing.

#### WI-3 — Run CI on Windows and Linux, and record `ML-DSA` support

- **domain:** `ci`
- **depends-on:** WI-2
- **decisions:** AD-17, AD-18, AD-20, AD-21, AD-22
- **satisfies:** AC-57, AC-63, AC-68
- **change:**
  - Replace `dotnetcore.yml` with `ci.yml`, for pull requests and pushes to `master`. Jobs `test-windows` and `test-linux` install .NET from `global.json` and Node from `test/interop/.node-version`, which this item adds, build, run the full test command with TRX and coverage output, and upload the results. A `pack` job uploads the packages.
  - Add `build/Test-Coverage.ps1` and its 79.9% report. A `coverage` job runs it on the merged results. Until chain A adds code to Core, that package is reported as empty. The AC-68 release check requires a figure for both.
  - Move `codeql-analysis.yml` to .NET 11. Give every workflow empty default permissions, and each job only what it needs. Pin actions by commit hash.
- **done when:** Both test jobs pass. Their `platform.json` files are quoted in the pull request, which answers Q-2. If neither system supports both `ML-DSA` sizes, the run halts for Fred (A-2). The coverage check fails on the made-up report and prints the package and `79.9`.

##### Chain A — signed tokens

#### WI-4 — Stub keys, making, checking and the API step

- **domain:** `identity`
- **depends-on:** WI-3
- **decisions:** AD-4, AD-5, AD-6, AD-7, AD-15, AD-34
- **satisfies:** AC-1, AC-12, AC-15 (surface only)
- **change:** Stub §3.3.1 except OpenBao, the encryption keys, DPoP and the passwords. Add the scheme registration and the internal units of chains A and C.
- **done when:** It builds, the members equal §3.3.1 for that part, and a test host starts and answers `GET /me` with 401.

#### WI-5 — Add the Node helper for the panva tests

- **domain:** `tests`
- **depends-on:** WI-3
- **decisions:** AD-17
- **satisfies:** AC-28, AC-31, AC-46 (support)
- **change:** Add `interop.mjs`, `package.json` and `package-lock.json` to `test/interop/`, with the build step of AD-17. The helper reads one JSON request per line and writes one JSON answer: `sign`, `verify`, `encrypt`, `decrypt` and `proof`. `sign` and `encrypt` take any header fields. Every check accepts only the algorithm named in the request. Owner: the JavaScript/TypeScript Unit Test Engineer.
- **done when:** With the pinned Node, on both systems, the helper signs and verifies its own token for each of the four house algorithms, makes and opens an encrypted one, and makes a DPoP proof. This is the first run of `ML-DSA` in Node on Linux and through panva/jose. If it fails, the item halts and reports it, as A-14 says. `npm audit` finds nothing at level High or above.

#### WI-6 — Write the failing tests for signed tokens

- **domain:** `tests`
- **depends-on:** WI-4, WI-5
- **decisions:** AD-7, AD-8, AD-15, AD-25, AD-26, AD-33, AD-34
- **satisfies:** AC-1, AC-2, AC-3, AC-4 (signing rows), AC-5, AC-6, AC-7, AC-8, AC-9, AC-10, AC-11, AC-12, AC-13 (signed rows), AC-14, AC-15, AC-16, AC-17, AC-26 (signing keys), AC-27 (signing keys), AC-28 (signed rows), AC-29, AC-30, AC-61
- **change:** Add the test issuer, the test API, the test clock and a token maker that does not use the library. Only the integration tests reference ASP.NET Core's JwtBearer package, for AC-16. Write one test per table row, by both routes where the criterion says so. The AC-61 test finds public members by reflection, so later chains are covered as they land. Add a unit test for each of this item's rows in E-1 to E-19 (§3.3.1), through a test host where the row needs a request. For repeated key IDs in a published key set, test each of these beside a good key with its own ID, whose token must be accepted: an `ES384` and an `ES512` key under one `kid`, with the `ES512` choice made; the same key listed twice; and a signing key that shares its `kid` with an off-list key, and with a key for encryption. Every token signed with a key under a repeated ID is refused. In all other tests, each published key has its own ID.
- **done when:** Red, apart from the guards of chain A.

#### WI-7 — Implement keys, making and checking of signed tokens

- **domain:** `identity`
- **depends-on:** WI-6
- **decisions:** AD-4, AD-6, AD-7, AD-8, AD-10, AD-15, AD-33, AD-34
- **satisfies:** AC-1 to AC-15, AC-17, AC-26 to AC-30 and AC-61, for signed tokens in direct use
- **change:** Core: key types, JWK reading and writing, the form check, `TokenCreator`, `TokenValidator`, and one read of an issuer's keys at first use. The refresh rules follow in WI-13.
- **done when:** The direct-use and unit tests of WI-6 are green.

#### WI-8 — Implement the one-step API setup

- **domain:** `identity`
- **depends-on:** WI-7
- **decisions:** AD-5, AD-7, AD-33
- **satisfies:** AC-1 to AC-3, AC-5 to AC-11, AC-13, AC-15, AC-16, AC-29 and AC-30, through the API
- **change:** Web: the handler, the startup check, the answers of §3.3.1, and log events for a refused token (Information) and for issuer keys that cannot be read (Warning, once each time `IssuerUnavailable` turns true).
- **done when:** All tests of WI-6 are green. No log event holds a token.

##### Chain B — encrypted tokens

#### WI-9 — Stub the encryption keys and encrypted making

- **domain:** `identity`
- **depends-on:** WI-8
- **decisions:** AD-2, AD-6, AD-9
- **satisfies:** AC-18 (surface only)
- **change:** Stub `DecryptionKey`, `EncryptionKey`, `CreateEncryptedAsync` and `DecryptionKeys`, and the internal units of chain B.
- **done when:** It builds, and the members equal §3.3.1 for that part.

#### WI-10 — Write the failing tests for encrypted tokens

- **domain:** `tests`
- **depends-on:** WI-9
- **decisions:** AD-2, AD-8, AD-9, AD-25, AD-26, AD-33
- **satisfies:** AC-4 (encryption rows), AC-13 (encrypted rows), AC-18, AC-19, AC-20, AC-21, AC-22, AC-23, AC-24, AC-25, AC-26 and AC-27 (encryption key), AC-28 (encrypted row)
- **change:** Write one test per table row. A test-side maker builds the off-list tokens without the library. Unit tests use the published examples of RFC 7518 Appendix C (key derivation) and RFC 3394 §4.6 (key wrap), and cover this item's rows in E-1 to E-19.
- **done when:** Red. Each refusal test uses a good encrypted token as its control.

#### WI-11 — Implement encrypted tokens

- **domain:** `identity`
- **depends-on:** WI-10
- **decisions:** AD-2, AD-8, AD-9, AD-33
- **satisfies:** AC-4, AC-13, AC-18 to AC-28
- **change:** Core: write and open the five-part form with a new sender key, a random 256-bit content key and a random 12-byte IV for each token. Clear content keys and derived keys after use.
- **done when:** Green. `rg UseRfcDefinitionOfEpkAndKid src` finds nothing.

##### Chain C — issuer keys over time

#### WI-12 — Write the failing tests for withdrawn and new keys

- **domain:** `tests`
- **depends-on:** WI-8
- **decisions:** AD-10, AD-25, AD-26
- **satisfies:** AC-34, AC-35, AC-36, AC-37
- **change:** Add an issuer handler that can fail in each way of AC-35 and counts reads. Write the four criteria, by both routes where they say so, and unit tests for every row of the §3.2 table. WI-4 is this chain's stubs step. For "the answer never completes", the test moves the clock 10 seconds while the request waits.
- **done when:** Red, apart from the guard of chain C.

#### WI-13 — Implement the key refresh rules

- **domain:** `identity`
- **depends-on:** WI-12
- **decisions:** AD-10
- **satisfies:** AC-34, AC-35, AC-36, AC-37
- **change:** Core: the decision function and the read rules of §3.2.
- **done when:** Green.

##### Chain D — signing through OpenBao

#### WI-14 — Stub the OpenBao key

- **domain:** `identity`
- **depends-on:** WI-8
- **decisions:** AD-11
- **satisfies:** AC-31 (surface only)
- **change:** Stub `OpenBaoSigningKey`, `OpenBaoOptions` and the internal units of chain D.
- **done when:** It builds, and the members equal §3.3.1 for that part.

#### WI-15 — Write the failing tests for OpenBao signing

- **domain:** `tests`
- **depends-on:** WI-5, WI-14
- **decisions:** AD-11, AD-18, AD-25, AD-26, AD-33
- **satisfies:** AC-26 and AC-27 (OpenBao key), AC-31, AC-32, AC-33
- **change:** Add the OpenBao fixture and `test/openbao/openbao.json`. The app's credential may only sign and read keys, and the audit file records every request. The test clock moves 5 minutes after the rotation in AC-31. Unit tests cover E-18 and E-19.
- **done when:** Red, on both systems, with the server really running. The fixture reports version 2.7.4 or later.

#### WI-16 — Implement OpenBao signing

- **domain:** `identity`
- **depends-on:** WI-15
- **decisions:** AD-4, AD-11, AD-33
- **satisfies:** AC-26, AC-27, AC-31, AC-32, AC-33
- **change:** Core: the two requests, the hash for each curve (SHA-384 and SHA-512), the JWS signature form, the 5-minute key details with one retry, clear errors, and cancellation.
- **done when:** Green. No error or log text holds the OpenBao token.

##### Chain E — DPoP

#### WI-17 — Stub the DPoP options and record

- **domain:** `identity`
- **depends-on:** WI-8
- **decisions:** AD-13, AD-30, AD-31
- **satisfies:** AC-44 (surface only)
- **change:** Add `Microsoft.IdentityModel.Dpop` to Web, at the version of the other Microsoft.IdentityModel packages. Stub `DPoPOptions`, `IDPoPProofRecord`, the `DPoP` property, and the internal units of chain E. Turning DPoP on has no effect yet.
- **done when:** It builds, and an API with DPoP turned on still works as a bearer API. Every setting that AD-30 names exists in the package version used. If one is missing, the item halts and reports it.

#### WI-18 — Write the failing DPoP tests

- **domain:** `tests`
- **depends-on:** WI-5, WI-17
- **decisions:** AD-13, AD-14, AD-25, AD-26, AD-30, AD-33
- **satisfies:** AC-8 (with DPoP on), AC-38, AC-39, AC-40, AC-41, AC-42, AC-43, AC-44, AC-45, AC-46
- **change:** Write one test per table row. The Node helper makes the `ML-DSA-65` proof of AC-41, so that row runs on both systems. AC-43 uses two test hosts with one atomic in-memory record. AC-46 uses the Node helper, and `Duende.AccessTokenManagement` against a token endpoint inside the test. Unit tests cover the 60-second limit to the fraction of a second, a replaced process-wide crypto factory at startup and later, and E-1 to E-4. Nobody opens the source of `Duende.AspNetCore.Authentication.JwtBearer` (C-12).
- **done when:** Red, apart from the guard of chain E.

#### WI-19 — Implement the DPoP check

- **domain:** `identity`
- **depends-on:** WI-18
- **decisions:** AD-7, AD-8, AD-13, AD-14, AD-30, AD-33
- **satisfies:** AC-8, AC-38 to AC-46
- **change:** Web: the `DPoP` scheme and header rules, the call to the package with AD-30's settings, the 60-second age check, the one-copy record, the startup checks, the 503 answer, and a log event at Error when the record fails. Write no check that the package already does.
- **done when:** Green. If a test shows that the package version used behaves differently from F-12 or F-13, the item halts and reports it.

##### Chain F — password rules

#### WI-20 — Stub the one step and the message describer

- **domain:** `identity`
- **depends-on:** WI-3
- **decisions:** AD-28
- **satisfies:** AC-48, AC-51 (surface only)
- **change:** Stub `AddExtendedPasswordRules`, `ExtendedIdentityErrorDescriber`, the validator's new constructor and the internal rule set. Behavior does not change yet.
- **done when:** It builds, and the kept tests pass.

#### WI-21 — Write the failing password tests

- **domain:** `tests`
- **depends-on:** WI-20
- **decisions:** AD-25, AD-26, AD-28
- **satisfies:** AC-48, AC-49, AC-50, AC-51
- **change:** Write one test per row. Change the kept tests that §3.3.4 lists, and no others.
- **done when:** Red, apart from the guards of chain F.

#### WI-22 — Implement the password rules

- **domain:** `identity`
- **depends-on:** WI-21
- **decisions:** AD-28
- **satisfies:** AC-48, AC-49, AC-50, AC-51, AC-61
- **change:** Web: the one step, which copies the app's existing password settings and checks them at startup; the rule set; the messages; and a plain loop for repeated characters.
- **done when:** Green.

##### Chain G — release

#### WI-23 — Stub the release workflow and scripts

- **domain:** `ci`
- **depends-on:** WI-3
- **decisions:** AD-21, AD-26, AD-27
- **satisfies:** AC-55, AC-67 (surface only)
- **change:** Add `release.yml` with its jobs, which do nothing yet. Add `build/Invoke-ReleaseTests.ps1 -Tag <tag> -Sha <commit>`, which runs Pester. Add `build/Test-TestFirst.ps1`, which writes an empty report, and `build/test-first.json` with the chains, test filters and guards of §3.7, without the tests it lists as outside the chains.
- **done when:** The runner exits 0 on an empty test file. `release.yml` runs and publishes nothing.

#### WI-24 — Write the failing release checks

- **domain:** `tests`
- **depends-on:** WI-23
- **decisions:** AD-19, AD-21, AD-26, AD-27, AD-32
- **satisfies:** AC-47, AC-52, AC-53, AC-54, AC-55, AC-56, AC-57, AC-58, AC-59, AC-62, AC-63, AC-64, AC-65, AC-66, AC-67, AC-68
- **change:** Write `build/tests/Release.Tests.ps1`, with one test per criterion and the tags of §3.7. The AC-54 project is written to a temporary folder outside the repository. The AC-47 test picks the first valid speed run as AD-32 says. Made-up run lists prove that a later pass does not replace an earlier failure. All GitHub calls only read. Owner: the PowerShell CI Engineer.
- **done when:** The tests of AC-47, AC-54, AC-55, AC-57, AC-65, AC-66 and AC-67 are red, apart from the guards of chain G. The other nine are outside the chain (§3.7). They run and report, whether they pass or fail.

#### WI-25 — Implement the release, speed and update tooling

- **domain:** `ci`
- **depends-on:** WI-24, WI-26
- **decisions:** AD-21, AD-22, AD-23, AD-26, AD-27, AD-31, AD-32
- **satisfies:** AC-47, AC-55, AC-64, AC-65, AC-67, AC-68
- **change:** Fill in `release.yml` as AD-21 says, with a last job that runs the `Published` checks and creates the GitHub release with the support statement and speed reports. Implement `Test-TestFirst.ps1`. Add `speed.yml` and `renovate.json`, which updates the Microsoft.IdentityModel packages in one pull request. Run the `Repo` checks in `ci.yml`.
- **done when:** On a commit without the security status, the `gates` job fails and names it. `Test-TestFirst.ps1` reports every chain merged so far as tests first. `speed.yml` gives a report on both systems. Renovate's config check passes.

#### WI-26 — Build the speed measurements

- **domain:** `backend`
- **depends-on:** WI-11, WI-16, WI-19, WI-24
- **decisions:** AD-32
- **satisfies:** AC-47
- **change:** Add the benchmark project with the 14 operations of AC-47: both sides and the control for the 11 limited ones, and the library alone for the 3 recorded ones. Microsoft.IdentityModel's switch is set in this project only. It writes `speed-<system>.csv`, with one line per operation: the means, the ratio, the control ratio, the versions and the code hash of AD-32.
- **done when:** A local run writes the full file. An operation over 1.10 with a valid control goes back to WI-7, WI-8 or WI-11 as a defect.

##### Documentation and release

#### WI-27 — Write the tested code behind the readme examples

- **domain:** `tests`
- **depends-on:** WI-11, WI-13, WI-16, WI-19, WI-22
- **decisions:** AD-13, AD-29
- **satisfies:** AC-60
- **change:** Add `ReadmeExamples/` to the integration tests, with one marked region and one test for each of the 13 IDs in §3.3.4, and the test that compares the readmes with the regions. The shared record example uses Valkey through `StackExchange.Redis`, with its database object mocked.
- **done when:** The 13 example tests pass. The comparison test fails only because the readmes do not hold the examples yet.

#### WI-28 — Write the readmes, changelog, security policy and support statement

- **domain:** `docs`
- **depends-on:** WI-24, WI-27
- **decisions:** AD-13, AD-19, AD-29, AD-30
- **satisfies:** AC-56, AC-59, AC-60, AC-62, AC-66
- **change:** Write the root readme, one readme per package, `CHANGELOG.md` with §3.3.4's phrases, `SECURITY.md` and `docs/algorithm-support.md`. The readmes also cover the feed setup, .NET 11.0.1 as the minimum, forwarded headers with DPoP, rotating OpenBao keys, and how each named choice changes the rules. The support statement and the AspNetCore readme say which algorithms a DPoP proof may use: `ES384`, `ES512` with its choice, and never `ML-DSA`. `CHANGELOG.md` must not contain the word AC-58 searches for.
- **done when:** The comparison test of WI-27 passes. The AC-62 check finds 10 of 10 topics. The AC-59 check passes on the latest CI results.

#### WI-29 — Review the whole release for security

- **domain:** `security`
- **depends-on:** WI-13, WI-25, WI-28
- **decisions:** AD-2, AD-5, AD-8, AD-9, AD-10, AD-11, AD-13, AD-14, AD-21, AD-30, AD-33, AD-34
- **satisfies:** AC-55
- **change:** Review both packages, the workflows and the readmes on the release commit, against T-1 to T-16 and §3.0. The reviewer changes no code. The session that ran the review then sets the commit status `release/security-review`, with a link to the review.
- **done when:** The Security Reviewer approves the release commit with no must-fix finding open. A later commit needs a new approval.

#### WI-30 — Check every gate and publish 1.0.0 (point of no return)

- **domain:** `ci`
- **depends-on:** WI-29, U-1, U-2, U-3
- **decisions:** AD-21, AD-27, AD-32
- **satisfies:** AC-47, AC-54, AC-55, AC-57, AC-59, AC-64, AC-65, AC-66, AC-67
- **change:**
  1. On the release commit, confirm the CI run. Run `speed.yml`, unless this code already has a valid run for each system. A valid run that failed halts the release until the code changes (AD-32).
  2. Run the `Gate` checks, and the AC-54 project against the built packages in a local folder.
  3. Start `release.yml`. It stops at `nuget-private` until Fred approves (U-4).
  4. After the push, the `Published` checks run.
- **done when:** Every check in §3.7 passes on the release commit. A failure before step 3 halts the release and is reported.

#### Unmapped work items

_Work with no tag in the allowed set. Never invent a tag — list it here with a
recommended owner so the orchestrator can route by judgment._

| ID | Title | Satisfies | Recommended owner | Why unmapped |
| --- | --- | --- | --- | --- |
| U-1 | Turn on private vulnerability reporting and Dependabot alerts | AC-65, AC-66 | Fred | A repository setting only its owner can change |
| U-2 | Give the Renovate app access to the repository, after WI-25 merges | AC-65 | Fred | An app installation only its owner can approve |
| U-3 | Create the environment `nuget-private` with Fred as its only required reviewer, and self-review allowed | AC-55 | Fred | A repository setting only its owner can change |
| U-4 | Approve the publish job | AC-55 | Fred | C-20: only Fred can say yes |

### 3.5 Sequencing

**First commit.** The commit that adds this spec also deletes `specs/net10-four-pillar-hardening.md`. The requirements report is never added. The person making that commit lists its path in `.git/info/exclude`, which is not part of the repository.

| Phase | Pull request | Work items | Starts when |
| --- | --- | --- | --- |
| 1 | PR 1, foundation | WI-1, WI-2, WI-3 | Gate 2 is approved |
| 2 | PR 2, chain A | WI-4, WI-5, WI-6, WI-7, WI-8 | PR 1 is merged and `ML-DSA` support is recorded |
| 2 | PR 3, chain F | WI-20, WI-21, WI-22 | PR 1 is merged |
| 2 | PR 4, chain G, first half | WI-23, WI-24 | PR 1 is merged |
| 3 | PR 5, chain B | WI-9, WI-10, WI-11 | PR 2 is merged |
| 3 | PR 6, chain C | WI-12, WI-13 | PR 2 is merged |
| 3 | PR 7, chain D | WI-14, WI-15, WI-16 | PR 2 is merged |
| 3 | PR 8, chain E | WI-17, WI-18, WI-19 | PR 2 is merged |
| 4 | PR 9, chain G, second half | WI-26, WI-25 | PR 4, PR 5, PR 7 and PR 8 are merged |
| 4 | PR 10, documentation | WI-27, WI-28 | PR 3 to PR 8 are merged |
| 5 | none | WI-29, then WI-30 | All pull requests are merged. The last merge is the release commit. |

- **In parallel.** The pull requests of one phase can run side by side. PR 5 and PR 6 both touch `TokenValidator`, so the second one merges `master` first. A merge commit keeps the test-first order. A rebase would not.
- **Critical path.** WI-1 → WI-2 → WI-3 → WI-4 → WI-6 → WI-7 → WI-8 → WI-17 → WI-18 → WI-19 → WI-26 → WI-25 → WI-29 → WI-30.
- **Point of no return.** WI-30, step 3. AC-55's records gate it.

### 3.6 Risks & mitigations

| ID | Risk | Likelihood | Impact | Mitigation | Affects |
| --- | --- | --- | --- | --- | --- |
| RK-1 | `windows-latest` does not support `ML-DSA` (F-10). | high | low | A-2 allows it. Those rows run on Linux, AC-3 runs for real on Windows, and the support statement says so. | WI-3, WI-6, WI-28 |
| RK-2 | Checking `RS256` misses the 10% limit, because that check is so short that small extras count. | med | med | The token is parsed once, settings are prepared per key, and the form check uses .NET's fast searches. WI-26 reports it before the release phase. | WI-7, WI-26 |
| RK-3 | A shared CI machine is too noisy for a 10% limit. | med | med | The control of AD-32 voids a noisy run. After 3 void runs for a system, the release halts and Fred decides. | WI-25, WI-30 |
| RK-4 | The library's own encrypted layer has a mistake that its own tests share. | low | high | Published RFC examples, exchange with panva/jose both ways, tests that change every part, and the review in WI-29. | WI-10, WI-11, WI-29 |
| RK-5 | An issuer's outage lasts over 1 hour, and its tokens are refused. | low | high | Fred chose this (R3-Q1). The Warning log event shows it from the first failed read, up to 30 minutes ahead. | WI-8, WI-13 |
| RK-6 | A new release of Microsoft.IdentityModel, its DPoP package included, changes a check. | med | high | Every setting is stated, never left to its default. The full suite runs on each Renovate pull request. | WI-7, WI-19, WI-25 |
| RK-7 | A download fails in CI (OpenBao, npm or NuGet). | med | low | Downloads are cached by hash. The failure names the address. One re-run is allowed. | WI-3, WI-15 |
| RK-8 | The first push to the feed fails, or only one package arrives. | med | low | The push skips a package that is already there, so the job can run again. | WI-25, WI-30 |
| RK-9 | A fault is found after 1.0.0 is published. | med | med | **Rollback is forward only.** The fix ships as 1.0.1 through the same gates, and Fred may delete the faulty version. Apps can return to their earlier version. | WI-30 |
| RK-10 | Clocks of an API's copies differ by over 60 seconds, so a shared record could drop a proof too early. | low | med | `keepFor` already adds 60 seconds. The readme asks for synchronized clocks. | WI-19, WI-28 |
| RK-11 | A repeat of the red check for AC-67 fails later, because a tool download has moved. | low | low | Each chain's red result is also recorded in its pull request when it is made. | WI-25 |

**Operations:** monitoring — RK-5, with the log events of WI-8 and WI-19: refused tokens, unreadable issuer keys and a failing record of proofs; backup — not applicable, no stored data is changed or destroyed; rollback — RK-9.

### 3.7 Test strategy

_Every AC maps to an executable check, or is explicitly recorded as manual. For each TDD chain, name its test seam. Name as a guard, with its reason, each acceptance test expected to pass against the stubs. Any other test that passes before implementation halts the chain._

**Seams.** Acceptance tests use only the public seam and the test seams named in §3.3.4. Unit tests use the internal units, which the stubs item creates.

| Chain | Items | Public seam | Internal units, with unit tests that fail first |
| --- | --- | --- | --- |
| A | WI-4, WI-6, WI-7, WI-8 | `SigningKey`, `TokenKey` exports, `TokenCreator.CreateSignedAsync`, `TokenValidator.CheckAsync`, `AddHouseTokenAuthentication` with `GET /me` | `TokenFormCheck` (parts, characters, header), `JwkReader` (kind, `alg`, `use`, size, repeated key IDs), `LifetimeRule`, `ChallengeWriter` (WI-8) |
| B | WI-9, WI-10, WI-11 | `DecryptionKey`, `EncryptionKey`, `TokenCreator.CreateEncryptedAsync`, `TokenValidator.CheckAsync`, `GET /me` | `P384Point`, `ConcatKdf`, `EncryptedTokenReader` |
| C | WI-4, WI-12, WI-13 | `TokenValidator.CheckAsync` and `GET /me`, with `BackchannelHttpHandler` and `TimeProvider` | `IssuerKeySchedule` (every row of the §3.2 table) |
| D | WI-14, WI-15, WI-16 | `OpenBaoSigningKey` with `TokenCreator.CreateSignedAsync` and the `TokenKey` exports | `OpenBaoAnswer` (key kinds, public keys, signature form) |
| E | WI-17, WI-18, WI-19 | `TokenAuthenticationOptions.DPoP`, `IDPoPProofRecord`, `GET /me` and `POST /me` | `DPoPProofStep` (settings, order and crypto factory check of AD-30), `ProofAge` (60 seconds), `SingleCopyProofRecord` |
| F | WI-20, WI-21, WI-22 | `AddExtendedPasswordRules`, `ExtendedPasswordValidator<TUser>.ValidateAsync`, `<newpassword>`, `AddErrorDescriber` | `PasswordRuleSet` |
| G, for 7 criteria only (listed below) | WI-23, WI-24, WI-25 (with WI-26 and WI-30) | `ci.yml`, `release.yml` and `speed.yml` runs, the feed, and GitHub's read API, through `build/Invoke-ReleaseTests.ps1` | none, because no library behavior changes |

**Guards.** These tests pass before the implementation, by design.

| Chain | Test | Why it passes early |
| --- | --- | --- |
| A | AC-14, the listing of members by reflection | The stubs already have the final surface, which takes no text as a key |
| A | AC-17, both parts | The stubs already have the final options, and all choices are off |
| A | AC-61, descriptions and null information | The build enforces both from WI-1 on |
| C | AC-37 | WI-7 reads the keys once and never again, so there is nothing to limit yet |
| E | AC-38 | It states that a bearer API is unchanged, and WI-8 already built that |
| F | AC-49, the two valid settings: equal lengths, and no value | Nothing rejects any setting yet |
| F | AC-50, the rows `aaa`, `aaaa`, `aAaA`, 64, 65 and 10,000 characters without repeats, and no value for both limits | The current validator is already right for them |
| G | AC-65 and AC-66, the settings checks | Only if Fred has already changed the setting |

**Outside the chains, and so outside AC-67's filter in `build/test-first.json`:**

- **Nine checks that WI-24 writes:** AC-52, AC-53, AC-56, AC-58, AC-59, AC-62, AC-63, AC-64 and AC-68. Their level is `build` or `lint`, so no chain covers them. They inspect files, packages and registries, and some pass at once because WI-1 and WI-3 already delivered what they inspect. Chain G is only AC-47, AC-54, AC-55, AC-57, AC-65, AC-66 and AC-67.
- **Tests that change no library behavior:** `PlatformReportTests` (WI-2), the helper's own checks (WI-5) and the readme example tests (WI-27).

**Not red until published.** In chain G, the tests of AC-54, AC-55 and AC-57 stay red until the release commit. WI-30 turns them green, and that does not halt WI-25.

**Where checks run.** "Both" means `dotnet test -c Release` in `test-windows` and `test-linux`. `Repo`, `Gate` and `Published` are the tags of AD-27.

| AC | Check | Level | Where it runs |
| --- | --- | --- | --- |
| AC-1 | Make and check with each key, both routes | integration | Both |
| AC-2 | Each algorithm without and with its choice | integration | Both |
| AC-3 | Refusal on the real system, or through the seam | integration | Both |
| AC-4 | One case per value, through `Generate`, `FromECDsa`, `FromMLDsa` and `FromJsonWebKey` | unit | Both |
| AC-5 | One case per token, both routes | integration | Both |
| AC-6 | One case per key, both routes | integration | Both |
| AC-7 | One case per `kid`, both routes | integration | Both |
| AC-8 | 10 tokens and a counting listener, both routes, and again with DPoP on | integration | Both |
| AC-9 | One case per token, both routes | integration | Both |
| AC-10 | Three issuers in one API | integration | Both |
| AC-11 | One case per time, both routes, test clock | integration | Both |
| AC-12 | One case per lifetime, test clock | unit | Both |
| AC-13 | One case per input, both routes | integration | Both |
| AC-14 | Reflection, and symmetric keys as JWKs | unit | Both |
| AC-15 | One host per configuration | integration | Both |
| AC-16 | Change `JwtBearerOptions` after the one step; record each as unreachable | integration | Both |
| AC-17 | Reflection against §3.3.2 | unit | Both |
| AC-18 | Make, take apart, open, send to the API | integration | Both |
| AC-19 | One case per `epk`, with the counting key | integration | Both |
| AC-20 | 10,000 tokens from 8 tasks | integration | Both |
| AC-21 | 7 changed tokens, both routes | integration | Both |
| AC-22 | 5 tokens, with memory and time limits | integration | Both |
| AC-23 | One case per content, both routes | integration | Both |
| AC-24 | One case per value, both routes | integration | Both |
| AC-25 | 7 failures compared, both routes | integration | Both |
| AC-26 | Every JSON member of each exported key and key set | integration | Both |
| AC-27 | Export, read back, use | unit | Both. The OpenBao row runs with the integration tests. |
| AC-28 | 10 exchanges with panva/jose | integration | Both |
| AC-29 | One API per setup | integration | Both |
| AC-30 | One case per issuer and type | integration | Both |
| AC-31 | 5 tokens through a real OpenBao | integration | Both |
| AC-32 | The audit file after AC-31 | integration | Both |
| AC-33 | One case per failure | integration | Both |
| AC-34 | Two runs with the test clock, both routes | integration | Both |
| AC-35 | One run per failure with the test clock | integration | Both |
| AC-36 | One token a minute with the test clock | integration | Both |
| AC-37 | 2,000 tokens and a read counter | integration | Both |
| AC-38 | Two requests | integration | Both |
| AC-39 | One case per variation, `ES512` with its choice included | integration | Both |
| AC-40 | One case per request | integration | Both |
| AC-41 | One case per change, `ES512` without its choice and `ML-DSA-65` with its choice included. The two 61-second rows test the library's limit and the package's. | integration | Both |
| AC-42 | One case per second use | integration | Both |
| AC-43 | 100 proofs to 2 hosts at once, then one in turn | integration | Both |
| AC-44 | One host per setup | integration | Both |
| AC-45 | A record that throws, and one that never answers. Status 503. | integration | Both |
| AC-46 | 4 proofs from two senders | integration | Both |
| AC-47 | For each system, the first valid speed run of the release's code (AD-32) | integration | `speed.yml`, then `Gate` |
| AC-48 | A `UserManager` and a rendered page | integration | Both |
| AC-49 | 5 settings, each by both paths | integration | Both |
| AC-50 | One case per password | unit | Both |
| AC-51 | 4 messages | integration | Both |
| AC-52 | Package details, icon and assemblies | build | `Repo` |
| AC-53 | License, copyright and notice lines | build | `Repo` |
| AC-54 | A new project against the feed | integration | `Published`. Before that, against a local folder in WI-30. |
| AC-55 | GitHub's records | integration | `Gate` for the records before publishing, `Published` for all |
| AC-56 | Evaluated project values, packages, `platform.json`, readmes | build | `Repo`. The readme part runs in `Gate`. |
| AC-57 | Both sets of results of the release commit | integration | `Gate` |
| AC-58 | The five counts | build | `Repo` |
| AC-59 | The statement against both sets of results | build | `Gate` |
| AC-60 | Readme blocks against tested regions | build | Both |
| AC-61 | Reflection, and one call per parameter with null | unit | Both |
| AC-62 | The phrases of §3.3.4 | lint | `Gate` |
| AC-63 | A release build and a changed copy | build | `Repo` |
| AC-64 | Audits and the public registries | build | `Gate` |
| AC-65 | Renovate's dependency list and GitHub's settings | integration | `Gate`. The alerts part runs locally with Fred's login. |
| AC-66 | `SECURITY.md` and GitHub's setting | integration | `Gate`. The setting runs locally with Fred's login. |
| AC-67 | `build/Test-TestFirst.ps1` over all chains | integration | `Gate`, locally |
| AC-68 | `build/Test-Coverage.ps1` on the real and the made-up report | build | `Repo` |

### 3.8 Domain tag summary

_The dispatch seam. One row per tag actually used._

| Tag | Work items | Suggested specialist |
| --- | --- | --- |
| `backend` | WI-1, WI-26 | C# Coding Expert |
| `identity` | WI-4, WI-7, WI-8, WI-9, WI-11, WI-13, WI-14, WI-16, WI-17, WI-19, WI-20, WI-22 | Identity Expert |
| `tests` | WI-2, WI-5, WI-6, WI-10, WI-12, WI-15, WI-18, WI-21, WI-24, WI-27 | C# Unit Test Engineer; JavaScript/TypeScript Unit Test Engineer for WI-5; PowerShell CI Engineer for WI-24 |
| `ci` | WI-3, WI-23, WI-25, WI-30 | CI/CD Pipeline Engineer |
| `docs` | WI-28 | Documentation Agent |
| `security` | WI-29 | Security Reviewer |

#### Raised for Gate 2

_§1.8 D-items the Architect could not decide; each is a question for Fred at Gate 2._

None. D-1 to D-13 are all resolved in §3.0. G2-1, which asked whether the DPoP proof check should still be built from scratch, was answered by Fred on 2026-12-24 (G2-D1) and is carried out by AD-30.

#### Gate 2 record

<!-- OWNER: Architect. Written when /spec relays Fred's Gate 2 decision. -->

_The readiness verdict, the count of security findings, Fred's decision, and the track he chose.
When he approved over `FAIL`, his reason, verbatim._

**2026-12-24 — approved by Fred**

- **Readiness verdict:** PASS in round 3, with 0 findings and 0 security findings. Round 1 was CONCERNS, with 4 findings, 2 of them security. Round 2 was CONCERNS, with 1 finding, which was security.
- **Decision:** `Approve (Recommended)`
- **Track:** `full`
- **Fred's decisions during Gate 2:** G2-D1, Microsoft's DPoP checker (AD-30); and the strict rule for repeated key IDs (AD-34).
