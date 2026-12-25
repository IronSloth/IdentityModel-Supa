# Why was my token refused?

This page is for you when your API answers 401, or when a `TokenValidator` gives an `Error`. Find the reason first, and then look it up here.

The checks stay on. Each fix below is on the side of the issuer or the caller, in your own settings, or a [named choice](../src/ValhallaTech.Security.IdentityModel/README.md#named-choices).

## Table of Contents

- [Find the reason](#find-the-reason)
- [A 401 without a reason](#a-401-without-a-reason)
- [The token itself](#the-token-itself)
- [The issuer's keys](#the-issuers-keys)
- [Encrypted tokens](#encrypted-tokens)
- [DPoP proofs](#dpop-proofs)
- [The app does not start](#the-app-does-not-start)

## Find the reason

The caller never sees the reason. It gets an empty 401 answer.

| You use | The reason is in |
| --- | --- |
| `AddHouseTokenAuthentication` | The API's own log, at level Information |
| `TokenValidator` | `TokenCheckResult.Error` |

In the log, ASP.NET Core writes its own text in front of the reason:

```text
Bearer was not authenticated. Failure message: The token is for another audience.
```

The word `Bearer` is there with DPoP too, because it is the name of the scheme in the app. If you see no such line, allow level Information for the log category `ValhallaTech.Security.IdentityModel.AspNetCore`.

The reason never holds a claim's value. To compare values, decode the token on your own machine. Never paste a real token into a website, because whoever has it may be able to use it.

## A 401 without a reason

Look at the `WWW-Authenticate` header of the answer. When it has no `error`, the API found no token to check, so the log has no reason.

| What you see | What it means | What to do |
| --- | --- | --- |
| `Bearer` | The request has no token with the `Bearer` scheme | Send `Authorization: Bearer <token>`. Check that no proxy drops the header. |
| `DPoP algs="ES384"` | DPoP is on, and the request has no token with the `DPoP` scheme | Send the token as `DPoP`, with a proof. See [Require DPoP](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#require-dpop). |
| A sign-in page, not a 401 | The app also calls `AddIdentity`, and the endpoint uses its cookie scheme | Name the `Bearer` scheme on the endpoint. See [Protect an API](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#protect-an-api). |
| 403, not 401 | The token was accepted, but a policy of your app refused the user | Check the policy. For claims named `role` or `roles`, see [Protect an API](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#protect-an-api). |

## The token itself

### Its form

| Message | What it means | What to do |
| --- | --- | --- |
| `The request has more than one Authorization header.` | The caller or a proxy added a second one | Send exactly one |
| `The token is too long.` | The token has more characters than the library reads | Make the token smaller at the issuer, for example with fewer claims |
| `The token does not have 3 or 5 parts.` | The text is empty, cut off, or not a JSON Web Token | Send the whole token. If the issuer gives short tokens without dots, ask it for JSON Web Tokens for this API. |
| `The token holds a character that is not allowed in the compact form.` | Often a space, quotation marks, or the word `Bearer` twice | Send the token exactly as the issuer gave it |
| `The token's header is not one JSON object in which every name is there once.` | The token was changed, or the issuer writes a name twice | Send the token unchanged. If it is unchanged, fix the issuer. |
| `The token's claims are not one JSON object in which every name is there once.` | The same, for the claims | The same |
| `The token's header has crit or zip, which are not allowed.` | The issuer uses an extension or compression | Turn it off at the issuer |
| `The token's exp, nbf or iat is not a number.` | The issuer writes a time as text | Write it as a number at the issuer |

### Its issuer, audience, type and lifetime

| Message | What it means | What to do |
| --- | --- | --- |
| `The token's issuer is not trusted.` | `iss` is missing, or is not exactly an issuer in your settings | Compare `iss` with `Issuer`, letter by letter. A slash at the end counts. For a second issuer that signs with RSA, see [Outside provider](../src/ValhallaTech.Security.IdentityModel/README.md#outside-provider). |
| `The token is for another audience.` | `aud` does not hold your `Audience` | The caller must ask the issuer for a token for this API. If `aud` does name this API, correct `Audience` in your settings. |
| `The token's typ does not count for its issuer.` | `typ` is not `at+jwt`, or not the `TokenType` that you set. The caller may have sent an ID token. | Send the access token. If the issuer writes another type in its access tokens, see [Token type](../src/ValhallaTech.Security.IdentityModel/README.md#token-type). |
| `The token has no exp, or its times do not allow its use now.` | The token has ended, is not valid yet, or has no `exp` | Get a new token. If new ones are refused too, correct the clocks of the issuer and the API. A difference of 60 seconds is allowed. |

### Its signature

| Message | What it means | What to do |
| --- | --- | --- |
| `The token's signature is wrong.` | The token was changed, or another key with the same key ID signed it | Send the token unchanged. At the issuer, give each new key its own key ID. |
| `The token's alg is not the algorithm of its key.` | The header names another algorithm than the one that counts for its key | For an outside provider that signs with RSA, name `RS256` or `PS256` in `OutsideProvider`, the one that it uses. For your own issuer, make `alg` and the key fit. |
| `The token is not valid.` | A check failed that has no message of its own | Get a new token. If new ones are refused too, compare the issuer's settings with yours. |

## The issuer's keys

A token names its key in `kid`, in its header. The library looks for that key among the public keys of the issuer.

### When the keys are read

- A token check starts a new read when the keys are 30 minutes old. It also starts one when a token names an unknown key ID, or when no keys count.
- Two reads of one issuer start at least 5 minutes apart. This also holds after a failed read.
- Published keys count for up to 60 minutes after the last good read.

So after you add or correct a key at the issuer, wait 5 minutes, or restart the API. For a key that must no longer count, follow [Withdraw a key at once](../src/ValhallaTech.Security.IdentityModel/README.md#withdraw-a-key-at-once). [Keys of an issuer](../src/ValhallaTech.Security.IdentityModel/README.md#keys-of-an-issuer) has the details, and the safe order in which to change a key.

### The keys could not be read

The reason is `The keys of the token's issuer could not be read.` The API's log also gets one warning for each outage:

```text
The keys of the trusted issuer <issuer> could not be read. Its tokens are refused while no earlier keys count.
```

Open the metadata document from the machine that runs the API. Its address is your `MetadataAddress`, or the issuer followed by `/.well-known/openid-configuration`. Then check each point:

- The machine reaches the address over `https`, and trusts its certificate.
- The answer is 200. A redirect does not count.
- `issuer` in the document is exactly your `Issuer`. A slash at the end counts.
- `jwks_uri` is an `https` address, and it also answers 200 without a redirect.
- The key set is a JSON object with a list named `keys`.
- Both answers together take less than 10 seconds, and each is at most 1 MiB.

### The key is unknown

The reason is `The token's kid names no key of its issuer.` The key that the token names is not among those that count.

| Cause | What to do |
| --- | --- |
| The token has no `kid` | Write the key ID into the header at the issuer |
| The key is new, and the last read was less than 5 minutes ago | Wait 5 minutes. Next time, publish a new key 60 minutes before you sign with it. |
| The key is not in the published key set | Get a new token, because the issuer may have withdrawn the key. If new ones are refused too, publish the key that the issuer signs with now. |
| Your app gives the keys itself, in `IssuerKeys` or `Keys` | Add the new public key, and restart the app. If the old key must no longer count, follow [Withdraw a key at once](../src/ValhallaTech.Security.IdentityModel/README.md#withdraw-a-key-at-once). |
| The key is for another algorithm, such as `ES256` | For an outside provider that signs with RSA, name `RS256` or `PS256` in `OutsideProvider`, the one that it uses. Sign with `ES384` at the issuer. For `ES512`, `ML-DSA` or an RSA provider, see [Named choices](../src/ValhallaTech.Security.IdentityModel/README.md#named-choices). |
| The key is for `ML-DSA`, and the API's system does not support it | Use a system that does. See [Algorithm support](algorithm-support.md#systems). |
| The RSA key of an outside provider has fewer than 3072 bits | The provider must use a longer key |
| The key's `use` or `key_ops` do not allow checking signatures | Correct them at the issuer, for example with `use` set to `sig` |
| Two keys in the set have the same key ID | Give each key its own ID |
| The published key holds its private part | See the text below this table |

**A private part in the key set.** The library never takes such a key from a key set, because its private part is no longer secret. Follow [Withdraw a key at once](../src/ValhallaTech.Security.IdentityModel/README.md#withdraw-a-key-at-once).

## Encrypted tokens

Every encrypted token that does not open gives the same reason, on purpose: `The token could not be decrypted.` The header of the token is readable without a key, so start there:

| Check | What to do |
| --- | --- |
| Does `DecryptionKeys` in the API hold a key? | If not, add the API's own decryption key. Without one, every encrypted token is refused. |
| Is `kid` the key ID of one of those keys? | If not, the sender used an old key or the key of another API. Give it the right public key. |
| Is `alg` `ECDH-ES+A256KW`, `enc` `A256GCM` and `cty` `JWT`? | If not, change it at the sender. No other pair counts. |
| Did the token arrive whole? | If not, send it unchanged |

`The encrypted token holds another encrypted token, and only a signed one is allowed.` means that the sender encrypted twice. It must sign the token, and then encrypt it once.

Any other reason is about the signed token inside, so look it up in the sections above. [Encrypted tokens](../src/ValhallaTech.Security.IdentityModel/README.md#encrypted-tokens) shows both sides, and how to change a key.

## DPoP proofs

The API checks the token first, and then the proof.

| Message | What it means | What to do |
| --- | --- | --- |
| `The token does not name its caller's key in cnf.jkt.` | The issuer did not bind the token to a key | Turn on DPoP at the issuer. The caller must also send a proof when it asks for the token. |
| `The token names another key than the DPoP proof.` | The caller signed the proof with another key | Use the key that the token was made for |
| `The request does not have exactly one DPoP header.` | The proof is missing, or is there twice | Send one proof in the `DPoP` header |
| `The form of the DPoP proof is wrong. <reason>` | The proof is no good JSON Web Token | Look the reason up in [Its form](#its-form) |
| `The DPoP proof is too old.` | The proof is over 60 seconds old | Make a new proof for each request, and correct the clocks |
| `The app changed CryptoProviderFactory after it started, so no DPoP proof counts.` | Code replaced the default factory, or gave it a custom crypto provider, after startup | Remove that change from the app |
| `The request has no address that a DPoP proof can name.` | The `Host` header is missing or wrong, or the API cannot use the path as it was sent | Send a correct `Host` header. In the path, percent-encode a space, a backslash, a `#` and every character outside ASCII, and leave out `%00`. If a proxy changes the path, or the app has a path base, see [Behind a proxy](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#behind-a-proxy). |
| `The DPoP proof's jwk is not only a public key.` | The `jwk` in the proof's header holds a private member | Put only the public key in the proof. Replace the key pair, because its private part was sent. |
| `The DPoP proof's iat is not a whole number.` | The caller wrote a fraction | Write `iat` in whole seconds |
| `The DPoP proof has an exp or an nbf that is no time in whole seconds.` | The caller wrote a fraction, or a number that is no date | Write them in whole seconds, or leave them out |
| `The DPoP proof's exp has passed, or its nbf lies ahead.` | The proof has ended, or is not valid yet | Make a new proof for each request, and correct the clocks |
| `The DPoP proof was used before.` | Each proof counts once | Make a new proof for each request, also when you try again |
| `The DPoP proof's htu does not have the path that the server reads in the request.` | The path was changed or encoded in another way | See [Behind a proxy](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#behind-a-proxy), and the characters to avoid in [Call an API that requires DPoP](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#call-an-api-that-requires-dpop). |

`The DPoP proof is wrong: <name>.` comes from the check in Microsoft.IdentityModel, and the name is Microsoft's. These are the usual ones:

| Name | What it means | What to do |
| --- | --- | --- |
| `HtuMismatch` | The proof names another address than the API sees | Name the address of the request in the proof. Behind a proxy, the API must see the caller's scheme and host. See [Behind a proxy](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#behind-a-proxy). |
| `HtmMismatch` | The proof names another HTTP method | Make the proof for the method of the request |
| `AthMismatch` | The proof was made for another token | Make the proof for the token that you send with it |
| `ProofExpired`, `ProofIssuedInFuture` | The proof is too old, or its time lies ahead | Make a new proof for each request, and correct the clocks |
| `AlgorithmDisallowed` | The proof uses an algorithm that does not count | Use a P-384 key with `ES384`. `ES512` counts when the API sets `AllowES512`. |
| `TokenTypeInvalid` | The proof's `typ` is not `dpop+jwt` | Correct it in the caller |

**The API answers 503.** The record of used proofs failed, so the API cannot tell whether the proof is new. The log has an entry at level Error that starts with `A request was not signed in, because its DPoP proof could not be recorded.` It ends with one of these:

- `The record of used DPoP proofs gave no answer in time.` Your store took more than 2 seconds. See [More than one copy](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#more-than-one-copy).
- `The record of used DPoP proofs failed with <type>.` Your store threw this exception. With `RunsAsOneCopy`, the date of the server went back. See [One copy of the API](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#one-copy-of-the-api).

## The app does not start

A wrong setting stops the app at startup. A `TokenValidator` that you build yourself throws an error with the same message. .NET can add the name of a parameter at the end.

| Message | What to do |
| --- | --- |
| `Issuer is required.` or `Audience is required.` | Set it. Often the configuration has no value under the name that the app reads. |
| `Issuer must be an https address for the issuer '<issuer>', because its keys are read from there.` | Use the `https` address of the issuer. If it publishes no keys, put its public keys in `IssuerKeys`. The message can also start with `MetadataAddress`. |
| `IssuerKeys and MetadataAddress are both set for the issuer '<issuer>'. Only one is allowed.` | Keep one. For an outside provider, the message says `Keys`. |
| `IssuerKeys of the issuer '<issuer>' cannot be used. <reason>` | The reason says what is wrong with a key. Give public keys only, each with its own key ID. |
| `The issuer '<issuer>' is named twice.` | Name each issuer once, in `Issuer` or in `OutsideProviders` |
| `'<algorithm>' is not allowed for an outside provider. Only RS256 and PS256 are.` | Name the one of the two that the provider uses |
| `Two decryption keys have the key ID '<id>'.` | Give each key in `DecryptionKeys` its own key ID |
| `Set exactly one of SharedProofRecord and RunsAsOneCopy.` | Choose one. See [Before you turn it on](../src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#before-you-turn-it-on). |
| `AddHouseTokenAuthentication was already called. Call it once.` | Remove the second call. For an outside issuer that signs with RSA, use `OutsideProviders`. |
