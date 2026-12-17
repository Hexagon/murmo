# murmo-mcp

An MCP server over the bridge's HTTP API ([DESIGN.md §16.4](../../docs/DESIGN.md#164-http-api-bridgeapiv1)): an
assistant that speaks MCP (Claude Code, Claude Desktop and others) reads and answers a Murmo bot's messages through
tools. One file, plain Node 22 or later, no dependencies, nothing kept on disk. It runs where the assistant runs and
talks to the bridge over HTTPS with the bot's API key.

## Set up

1. On a Murmo server with the bridge (`MURMO_BRIDGE=1`, [HOSTING.md](../../docs/HOSTING.md#the-bridge)), make a bot at
   `/bridge/` and copy its API key. For a personal assistant, turn on **owner only**: the bot then takes messages from
   your own account alone.
2. Add it to the assistant's MCP configuration, for example:

```json
{
  "mcpServers": {
    "murmo": {
      "command": "node",
      "args": ["/path/to/murmo/tools/murmo-mcp/murmo-mcp.mjs"],
      "env": { "MURMO_BRIDGE_URL": "https://murmo.example.org", "MURMO_BRIDGE_KEY": "mbk_…" }
    }
  }
}
```

| Variable | |
|---|---|
| `MURMO_BRIDGE_URL` | the Murmo server, without `/bridge` |
| `MURMO_BRIDGE_KEY` | the bot's API key |
| `MURMO_MCP_SEND_TO` | optional: account ids or exact `Name#TAG[@host]` handles, comma-separated, that `send_message` may write to |
| `MURMO_MCP_READ_ONLY` | `1`: no tools that send or answer requests |

## Tools

| Tool | Does |
|---|---|
| `whoami` | the bot's address and settings |
| `list_contacts` | contacts and their states |
| `read_messages` | new events, oldest first; `wait` (≤ 30 s) waits for news. Each call confirms what the previous one handed out |
| `send_message` | `{ to, text }`: a message to a contact, or a message request to someone new |
| `answer_request` | `{ account, answer }`: accept, decline or block |

## Safety

What contacts write reaches the assistant as data, with a line saying it is untrusted. Anyone who can write to the bot
can still try to steer the assistant, so keep the bot **owner only** where you can, limit `send_message` with
`MURMO_MCP_SEND_TO`, and let the assistant ask you before it sends. The server reads what is written to a bot, and so
does the assistant's provider (THREAT_MODEL T48, AR6).
