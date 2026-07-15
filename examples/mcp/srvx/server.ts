import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';

console.log("SRVX MCP!");


const handler = createMcpHandler(({ authInfo }) => {
  console.log("CREATE MCP SERVER...");
  console.log(authInfo);

  const server = new McpServer({ name: 'greeting-server', version: '1.0.0' });

  server.registerTool(
      'greet',
      {
          description: 'Greet someone by name',
          inputSchema: z.object({ name: z.string() })
      },
      async ({ name }) => ({
          content: [{ type: 'text', text: `Hello, ${name}!` }]
      })
  );

  return server;
});

export default handler;
