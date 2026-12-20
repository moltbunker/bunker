# Recovery kit

[Owner authority](../runtime/crypto/authority) · [Threat model](../protocol.md)

The recovery kit is twelve words. On a computer that has nothing else, they bring back the owner key. Nobody can reset them, and anyone who has them can sign as the owner.

The same words derive separate owner, [data](agent-data.md) and [local wallet](../docs/wallet.md) keys. A restored vault can sign for the same disposable BUNKER account. Recovering a vault alone does not reconstruct the agent list, application data, deployment approvals or payment journal. An external wallet has its own recovery procedure.

## Words

The kit is 16 random bytes from the operating system. They are written as twelve words by [BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki): the 128 bits are followed by the first four bits of their SHA-256, and each group of 11 bits picks one word from the English list of 2,048. The [list](../runtime/crypto/authority/src/english.txt) is the published one, with SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.

Four check bits catch a mistyped word 15 times out of 16. A word outside the list is always caught. A changed kit that passes the check gives another, empty owner key, and nothing can tell the difference on a computer that holds only the kit.

## Keys

| Step | Rule |
|---|---|
| Seed | PBKDF2-HMAC-SHA512 over the twelve words joined by single spaces, salt `mnemonic`, 2,048 rounds, 64 bytes. This is the BIP39 seed with no extra passphrase. |
| Owner key | HKDF-SHA512 with salt `bunker/kit/v1`, the seed as input and info `owner`. The first 32 bytes are the Ed25519 seed. |
| Data key | The same with info `data`. Each [agent's data key](agent-data.md) comes from it. |
| Local wallet | BIP32 secp256k1 at `m/44'/60'/0'/0/0`, the first Ethereum account. The address uses the low 20 bytes of Keccak-256 over the uncompressed public key without its leading 04 byte. |

The [kit tests](../runtime/crypto/authority/src/kit.rs) cover published BIP39 vectors and two independently computed owner seeds. The [wallet vectors](../runtime/crypto/authority/src/wallet/tests.rs) check the Ethereum account and signed decisions. Keep the words private. Importing this kit into other software would also expose the owner and data keys.

## Vault

A vault made by `init` or `kit-restore` starts with `BKAUTH02` and seals the 16 bytes of the kit, 80 bytes in all. The passphrase, Argon2id parameters, header and cipher are those of the [first layout](../protocol.md#local-key-boundaries). The keys are worked out again each time the vault is opened.

A vault that starts with `BKAUTH01` seals a random signing seed in 96 bytes. It still opens and signs. It has no kit, and none can be made for it.

## Commands

The three kit commands and `wallet-sign` require a terminal belonging to the same account. The words are shown and typed on a screen of their own, which is cleared and left before the command ends. They are never passed in arguments, the environment, a pipe or the reply. The kit commands return the same public owner key as `init`.

| Command | What it does | Refused when |
|---|---|---|
| `kit-make VAULT` | Asks for the passphrase, shows the twelve words and asks for three of them, chosen at random. Three tries. | The vault has no kit, the passphrase is wrong, or the three words were wrong three times |
| `kit-check VAULT` | Asks for the passphrase and the twelve words, and says whether they are this vault's kit | Any word differs |
| `kit-restore VAULT` | Asks for the twelve words and a new passphrase twice, then makes the vault | A vault is already there, a thirteenth word was typed, the words failed their check three times, or the passphrases are short or differ |
| `wallet-address VAULT [EXPECTED]` | Returns the lowercase 0x address. Supply the previously recorded address after restore to check continuity. | No kit, wrong passphrase or a different address |
| `wallet-sign VAULT DECISION` | Shows a local chain 31337 challenge or exact escrow action on the owner's terminal. Requires explicit approval and the vault passphrase. A charge also requires the matching twelve words. | Noninteractive input, malformed or expired terms, a different payer or failed backup check |

The authority limits each screen to ten minutes. The Mac daemon sets a four-minute deadline for a kit command. Wallet reviews expire sooner. Ctrl-C, Ctrl-D and Escape cancel. Arrow keys do nothing. Several words can be typed or pasted at one prompt, in capitals or with numbers and punctuation between them. Only letters, spaces and tabs count. On a Mac, `bunker kit make`, `bunker kit check` and `bunker kit restore` use the authenticated `RecoveryKit` method. The daemon checks the requesting process and its foreground terminal before starting the pinned signer. It passes the verified terminal directly to the authority. Kit words and passphrases stay out of RPC. A custom vault must be named `owner.vault` in a private folder.

Use only a fresh disposable kit for this exercise. Pipe the wallet signature directly to the [local wallet commands](../docs/wallet.md#pair-a-disposable-payer). The signer never needs a chain connection. It checks the local review expiry using its own clock. The daemon checks contract nonces and time against the pinned chain.

## Limits

- On a computer that never held this owner key, a restored vault starts a new [release journal](../docs/development.md#independent-plan-approval). It does not know which releases the lost computer signed. Where an earlier journal is still in the folder, it is used again.
- The programs that work the keys out do not wipe every working copy from memory before they end. Core dumps are off.
- If `bunker` itself is killed outright while a kit screen is up, the terminal can be left without echo. `reset` brings it back.
- The kit is as strong as the place it is kept. It is not protected by the passphrase.
- A terminal can keep what it showed in ways this program cannot clear, such as a recording or a screenshot.
