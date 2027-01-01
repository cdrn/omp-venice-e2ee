# Connect Oh My Pi to Venice and run an encrypted tool call

[Oh My Pi (omp)](https://github.com/can1357/oh-my-pi) includes a Venice provider. It uses HTTPS, so Venice’s API can read the request. Selecting an `e2ee-*` model alone does not encrypt the messages to the model enclave. This recipe uses the independent `omp-venice-e2ee` plugin to add that step.

You’ll need omp, a Venice account with API credit, and a terminal. Use only a disposable example until you’ve reviewed the [security limits](https://github.com/cdrn/omp-venice-e2ee#what-it-protects-and-what-it-does-not). Plugins can access local data and credentials.

## 1. Connect and install

Create a [Venice API key](https://venice.ai/settings/api). Run `omp login venice` and paste the key into omp’s prompt, not into a chat or shell command. Skip login if you already use `VENICE_API_KEY`.

```sh
omp plugin install 'github:cdrn/omp-venice-e2ee#v0.2.0'
omp plugin list
```

Start a new session after installing. Stop if the plugin isn’t enabled, an extension fails to load, or your settings allow automatic fallback to an unencrypted model. A fallback or model switch can replay the full history outside the enclave.

## 2. Check model support

Venice publishes the supported protocols in its [model catalog](https://api.venice.ai/api/v1/models). With `curl` and `jq`, list models with native tools and sealed requests:

```sh
curl -fsS https://api.venice.ai/api/v1/models | jq -r '
  .data[] | .model_spec.capabilities as $c |
  select((.id | startswith("e2ee-")) and $c.supportsFunctionCalling and
    (($c.e2eeProtocols // []) | index("near-v4"))) | .id'
```

Use an ID in that list for the next step. The plugin chooses `near-v4` when advertised: it verifies hardware evidence and seals the full request, including native tool definitions and results. If a model only advertises `v1`, the plugin encodes tools in encrypted message text and relies on Venice for part of attestation. In v1 an active relay could read replies or inject tool calls. Neither protocol guarantees the model’s behavior or the safety of a tool action.

## 3. Try a coding task in an empty directory

This command makes a billable inference request. Replace the example ID if it is no longer listed. The random input appears only in the file, not the prompt.

```sh
cd "$(mktemp -d)" || exit 1
n=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
printf 'export const total = %s + 7;\n' "$n" > example.js
omp -p --no-session --tools read --model venice/e2ee-qwen3-6-35b-a3b \
  'Read example.js with the read tool. What is total? Answer with one number.'
printf 'Expected: %s\n' "$((n + 7))"
```

Compare the assistant’s answer with `Expected`. A match exercises file reading and the return trip through the model. **A correct answer is not proof of encryption.** To inspect how the plugin handles plaintext and incomplete replies, see the [transport tests](https://github.com/cdrn/omp-venice-e2ee/tree/v0.2.0/test).

## 4. Troubleshoot safely

- **No supported protocol:** refresh the catalog and select an available E2EE model. Don’t silently switch to a regular model with the same history.
- **Attestation failure:** check connectivity to Venice, Intel and NVIDIA verification services. Retry later without disabling verification.
- **No tool call:** confirm that `read` is enabled and use a model that advertises native tool support. Tool behavior varies by model.
- **Reporting an issue:** share the omp version, plugin version, model ID and redacted error category. Do not post session files, HTTP dumps, API keys or private source code. `--no-session` does not prevent all local logging.
