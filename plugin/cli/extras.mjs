// What prism setup prints about two OTHER tools, for the person to run themselves: e2e's MCP server (page tools for the
// after-change playbook) and BLA (hardening of shipped client code). Prism never starts, registers or passes on either one:
// this file only builds text. scanner/tests/test_e2e_guard.py lists this file and its test by name, the same way it lists the playbook files.

export const E2E_MCP_COMMANDS = {
  "claude-code": "claude mcp add --scope project e2e -- npx e2e mcp",
  codex: "e2e init --yes --skills none --mcp .codex/config.toml   (or add [mcp_servers.e2e] with command = \"npx\" and args = [\"e2e\", \"mcp\"] to .codex/config.toml)",
  cursor: 'add {"mcpServers":{"e2e":{"command":"npx","args":["e2e","mcp"]}}} to .cursor/mcp.json',
};
export const BLA_COMMAND = "npx bla-agents setup";

/** The optional-tools block: plain words, exact commands, what each downloads, and the warning. `ids` are the clients the person is setting up. */
export function extrasText(ids = Object.keys(E2E_MCP_COMMANDS)) {
  const lines = [
    "Two optional tools are separate from Prism. Prism does NOT set them up and never runs them; run them yourself in your project if you want them.",
    "",
    "1. e2e's MCP server. It lets your agent open and click through your running app, which the after-change playbook uses to walk the paths a change touches.",
    "   Prism's own attacks do not need it. Run it from your project folder, so it uses the e2e version your project has installed (npx fetches e2e from npm when there is none):",
  ];
  for (const id of ids) if (E2E_MCP_COMMANDS[id]) lines.push(`     ${id}: ${E2E_MCP_COMMANDS[id]}`);
  lines.push(
    "   Warning: its run_code tool runs any JavaScript with a test file's authority, so whatever steers your agent (a page it reads, a pasted prompt) can run code on your machine.",
    "   Keep your agent's approval prompt on for run_code and never allow-list it. Prism's playbook tells the agent not to use it, and Prism never starts this server for you.",
    "",
    `2. BLA. ${BLA_COMMAND} downloads the bla-agents package from npm and registers BLA's own MCP server with every coding agent it finds, under its own prompts.`,
    "   It hardens client code you ship (a built web bundle, an app). Prism works without it, and it matters only if you ship client code.",
  );
  return lines.join("\n");
}
