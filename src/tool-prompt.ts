import type { Context } from "@oh-my-pi/pi-ai";
import { renderToolCatalog } from "@oh-my-pi/pi-ai/dialect";

type Tools = NonNullable<Context["tools"]>;

/**
 * Tool instructions appended to the system prompt of an encrypted model.
 *
 * omp builds the rest of the system prompt for native function calling, and
 * these models are trained to answer a tool prompt in their family's own
 * markup, which the enclave discards. The text below therefore says plainly
 * that there is no function calling, shows the one accepted form, and names
 * the forms that are lost. Calls are parsed by omp's `xml` in-band scanner.
 */
export function renderToolPrompt(tools: Tools): string {
	return `# Calling tools in this session

This session has NO built-in function calling. Everything said above about tools describes what they do, not how to call them. A tool runs only when your reply contains the call written out as plain text, in exactly this form:

<invoke name="TOOL_NAME"><parameter name="ARGUMENT_NAME">value</parameter></invoke>

For example, to run a shell command with the \`bash\` tool:

<invoke name="bash"><parameter name="command">ls -la</parameter></invoke>

Rules:
- Write the \`<invoke>\` block yourself, as ordinary text. Do NOT use your native tool-call format or any special tool-call tokens: those are discarded before they reach me and the call is lost.
- A bare command line such as \`read notes.txt\` does nothing, and neither does a tool's input written on its own (a patch, a file body, a script). Only an \`<invoke>\` block calls a tool, and the input goes inside its \`<parameter>\`.
- \`name\` must be one of the tools listed below; each \`<parameter>\` name must be one of its parameters.
- Write parameter values literally, exactly as they should be received: no HTML escaping (\`a & b\`, never \`a &amp; b\`) and no surrounding quotes. A value may span many lines. Values that are not strings (numbers, booleans, arrays, objects) are written as JSON.
- To make several calls, write several \`<invoke>\` blocks one after another in the same reply.
- After the last \`</invoke>\`, stop. The results arrive in the next message inside \`<tool_response>\` blocks. Never write \`<tool_response>\` yourself.
- When you are not calling a tool, reply normally.

Tools, one JSON object per line (name, description, JSON Schema of the parameters):

${renderToolCatalog(tools)}`;
}
