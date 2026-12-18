# omp-venice-e2ee

An [omp](https://github.com/can1357/oh-my-pi) plugin that end-to-end encrypts conversations with Venice's enclave-hosted `e2ee-*` models.

Without it, omp sends these models plaintext: inference runs in a TEE, but Venice's API in front of the enclave can read every prompt. With it, Venice's API relays ciphertext only. Other Venice models are not affected.

## Install

Requires omp 19.4.7 or later and a Venice API key (`omp login venice` or `VENICE_API_KEY`).

```sh
git clone https://github.com/cdrn/omp-venice-e2ee.git && cd omp-venice-e2ee
bun install --production
omp plugin link .
```

Or load it for one run without installing: `omp -e /path/to/omp-venice-e2ee --model venice/e2ee-glm-5-3-flash`.

Then pick any `venice/e2ee-*` model. There is nothing to configure.

## What it does

For a model whose id starts with `e2ee-`, the plugin takes over the request ([Venice's protocol](https://docs.venice.ai/guides/features/tee-e2ee-models)):

1. **Attests the enclave.** It fetches `/tee/attestation` with a fresh nonce and accepts the enclave's key only if Venice reports the attestation verified, the model and nonce match, the TDX quote is not in debug mode, and the quote's report data binds that key and the nonce.
2. **Moves tools into the conversation.** Native `tools` and structured tool calls travel outside the encryption, so the tool catalog, tool calls and tool results are written into message text, and calls are parsed back out of the model's reply.
3. **Encrypts every message**, for every role, to the attested key (ECDH on secp256k1 with a fresh client key per request, HKDF-SHA256, AES-256-GCM). Apart from the ciphertext, only the model id and a fixed list of content-free settings (token limits, temperature, reasoning effort and similar) are sent; other request fields and host headers are dropped.
4. **Decrypts the streamed reply**, including the model's reasoning.

It fails closed. A request is refused, never sent in plaintext, when attestation fails, when it carries images, or when it still carries native tools. A reply fails when any part of it is not ciphertext for that request.

## What it protects, and what it does not

It keeps prompts, the system prompt, tool definitions, tool calls, tool results and replies out of Venice's request path and logs: a relay that only observes sees ciphertext.

It does not protect against a relay that actively interferes:

- **Attestation is only partly checked.** The quote's Intel signature chain, TCB level and enclave measurements are not verified locally; Venice's `verified: true` is trusted. A provider that forges the attestation, or runs a genuine enclave with different software, is not detected.
- **The reply key travels in a header.** The enclave encrypts the reply to a client key sent in the clear. Venice's protocol does not document a binding between that header and the encrypted request, so a relay that swaps it may be able to read replies.
- **Replies are not authenticated.** Reply chunks are encrypted to the client key by an ephemeral sender, not signed by the attested key. A relay can inject content, including a tool call that omp would run. It can do the same to any unencrypted model; encryption does not remove that.

Other things to know:

- **Metadata is visible to Venice:** your API key, the model, message roles, count and sizes, sampling settings, token usage and timing.
- **Fallback models undo it.** If you configure omp to fall back from an `e2ee-*` model to another model (`retry.fallbackChains`), a failed turn is replayed there in plaintext. Do not chain encrypted models to unencrypted ones. A session switched to another model sends its history to that model.
- **Local files are plaintext.** omp's session files and logs are stored unencrypted on your machine as usual, and omp writes the plaintext request to `~/.omp/logs/http-400-requests/` when Venice rejects one.
- **No prompt caching.** Every request uses a fresh key, so ciphertext never repeats; long sessions cost more.
- **No images, web search or file uploads** through these models.

## Model status

Tool calling depends on each enclave's serving stack and on the model following a text tool format. Measured 2026-12-07 with omp 19.4.7, four runs each of a fix-the-tests-then-extend task that needs between five and nineteen tool calls:

| Model | Runs completed | Notes |
| --- | --- | --- |
| `e2ee-glm-5-3-flash` | 4 of 4 | 13 to 30 s per run |
| `e2ee-qwen3-6-35b-a3b` | 4 of 4 | 10 to 22 s per run |
| `e2ee-kimi-k3-1-pro-p` | not measured | its attestation endpoint returned HTTP 502 and 429 throughout |
| `e2ee-deepseek-v4-1-flash-1017` | 0 of 9 first turns | answers in its native tool format, which the enclave discards; chat without tools works |

Other `e2ee-*` models are encrypted the same way but have not been tested with tools.

GLM occasionally ends a turn after announcing a tool call without writing one (2 of 9 first turns in a separate measurement, 1 of 4 short runs); the session stops there and needs a nudge to continue.

Known tool-format limits: a model that answers in its family's native tool markup gets an empty or unparsed reply. A tool argument cannot contain the literal text `</parameter>`. A `toolChoice` of `none` is honoured; a named tool narrows what the model is offered but not what it may call back, and `any` and `required` are not enforced.

## Development

```sh
bun install
bun test        # 16 tests: protocol round trip against an independent enclave fake, forged attestations, stream framing, plugin routing
bun run check   # types
```

`src/e2ee.ts` is the transport (attestation, encryption, stream decryption) and has no omp imports. `src/index.ts` registers the provider override and does the tool conversion with omp's dialect helpers from `@oh-my-pi/pi-ai`. `src/tool-prompt.ts` is the tool instructions given to the model.

The plugin uses omp's extension API (`registerProvider` with a `stream` override) and `@oh-my-pi/pi-ai`'s `dialect` and `providers/openai-completions` exports. It was built and tested against omp 19.4.7.

## Licence

MIT
