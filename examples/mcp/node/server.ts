import { createServer } from 'node:http';
import { localhostHostValidation, localhostOriginValidation, toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';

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

const nodeHandler = toNodeHandler(handler);
const validateHost = localhostHostValidation();
const validateOrigin = localhostOriginValidation();

createServer((req, res) => {
  if (!validateHost(req, res) || !validateOrigin(req, res)) return;
  void nodeHandler(req, res);
}).listen(3000, '127.0.0.1');
