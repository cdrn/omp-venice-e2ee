# omp-venice-e2ee

An independent [Oh My Pi (omp)](https://github.com/can1357/oh-my-pi) plugin for Venice’s `e2ee-*` models. It encrypts prompts, source files returned by tools, and tool calls on your machine before they reach Venice’s API. Other Venice models keep using the built-in provider.

Selecting an enclave-hosted model alone doesn’t do this: HTTPS ends at Venice’s API. This plugin implements [Venice’s client-side encryption protocol](https://docs.venice.ai/guides/features/tee-e2ee-models#e2ee-models). **Experimental.** Read the [security limits](#what-it-protects-and-what-it-does-not) before sending sensitive data.

## Install

```sh
omp plugin install github:cdrn/omp-venice-e2ee
```

Use a recent omp (tested with 19.8.2). If you haven’t set `VENICE_API_KEY`, run `omp login venice` and enter a [Venice API key](https://venice.ai/settings/api). Start a **new session** after installing. Check `omp plugin list` for `omp-venice-e2ee` and stop if the extension reports a load error.

```sh
omp --model venice/e2ee-qwen3-6-35b-a3b
```

Use `omp plugin upgrade omp-venice-e2ee` to update a GitHub install. To remove it, run `omp plugin uninstall omp-venice-e2ee` and restart omp. The built-in provider does not add enclave encryption on its own.

For a pinned version, model discovery and troubleshooting, see the [Venice integration guide](https://github.com/cdrn/omp-venice-e2ee/blob/main/guide.md).

## Try a read-only coding task

In an empty directory, create a small file and give the agent only the `read` tool. This makes a billable request using your Venice account.

```sh
printf '%s\n' 'export const discount = (price, percent) => price * (1 - percent / 100);' 'export const sample = discount(84, 25);' > pricing.js
omp -p --no-session --tools read --model venice/e2ee-qwen3-6-35b-a3b \
  'Use read on pricing.js. What does sample evaluate to? Reply with just the number.'
```

![Replay of a real v0.1.0 run: Qwen calls read on pricing.js and answers 63](https://raw.githubusercontent.com/cdrn/omp-venice-e2ee/main/demo.gif)

The replay shows the prompt, file read and answer from a live v0.1.0 session, with timing condensed. A correct answer tests the agent workflow, not the encryption. The transport tests check what goes over the wire.

## How it works

The plugin checks the **wire model ID**, including aliases. For `e2ee-*` requests it reads the public `/models` catalog and selects a protocol before building the chat request. It caches protocol discovery and verified keys for up to ten minutes. Unknown protocols, failed verification and unsupported content stop the request. A failed sealed turn is never retried with legacy encryption or plaintext by this plugin.

| | Sealed (`near-v4`) | Legacy (`v1`) |
| --- | --- | --- |
| Selection | Preferred whenever advertised | Used when the model advertises v1 but not near-v4 |
| Request | Full OpenAI request encrypted, including native tool definitions, arguments and results | Each message encrypted separately. Tools and results are encoded into message text and parsed locally. |
| Attestation | NEAR AI SDK verifies the gateway and model evidence, including GPU evidence | Checks Venice’s `verified` flag, nonce, model, TDX quote format, debug bit and key binding |
| Replies | SDK decrypts sealed events and checks stream completion | Decrypts message text and reasoning; no authenticated sender identity |

A sealed request rejected with `421 e2ee_attestation_stale` gets one fresh attestation and a newly encrypted retry. The [Venice migration guide](https://docs.venice.ai/guides/features/e2ee-migration) describes the wire formats. Protocol availability can change per model.

## What it protects, and what it does not

- **Trust and verification.** Sealed mode verifies hardware evidence, not the model weights, application code or deployment approval. It may contact Intel and NVIDIA verification services. It does not fetch separate signed inference receipts. Protocol discovery relies on the HTTPS catalog. A model name alone does not guarantee sealed mode.
- **Legacy v1 trusts Venice.** The plugin doesn’t verify the Intel signature chain, TCB level or measurements locally in v1. A malicious relay could substitute the public reply key, read replies, or inject content including tool calls. Treat tool requests as untrusted. The v1 transport uses ephemeral secp256k1 keys, HKDF-SHA256 and AES-256-GCM.
- **Metadata stays visible.** Venice sees your API key, model, sizes and timing. Usage may be visible. In v1, roles, message counts and sampling controls also travel in the clear.
- **Fallbacks can reveal history.** Remove unencrypted targets from `retry.fallbackChains`. Switching to an unencrypted model can replay the entire conversation there. This plugin does not control other providers or tools that send data elsewhere.
- **Local data is not encrypted.** Session files, logs and HTTP error dumps may contain plaintext. Plugins run with your local permissions. Review the source and limit available tools before using private repositories.
- **Text only.** No images, uploads or Venice web search. Encryption prevents ordinary prompt caching. In v1, tool reliability depends on the model following the text format; named tools narrow what’s offered, not what a model can emit. Required calls are not enforced. A literal `</parameter>` cannot appear inside an argument.

## Development

```sh
bun install --frozen-lockfile
bun test
bun run check
```

To load a checkout for one session, run `omp -e /path/to/omp-venice-e2ee --model venice/e2ee-qwen3-6-35b-a3b` instead of installing it. The tests exercise protocol discovery, attestation checks, wire encryption, streaming failures and tool routing without a Venice API key.

## Licence

MIT
