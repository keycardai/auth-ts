import { createMcpHandler, hostHeaderValidationResponse, originValidationResponse, McpServer } from '@modelcontextprotocol/server';
import { createAuth } from '@keycardai/auth'
import * as z from 'zod/v4';

process.loadEnvFile();

const auth = createAuth({
  issuer: process.env["KEYCARD_ISSUER"],
  audience: process.env["KEYCARD_CLIENT_ID"],
})

const PLATONIC = [4, 6, 8, 12, 20];

const handler = createMcpHandler(({ authInfo }) => {
  console.log("CREATE MCP SERVER...");
  console.log(authInfo);

  const server = new McpServer({ name: 'greeting-server', version: '1.0.0' });

  server.registerTool(
      'roll_dice',
      {
          description: 'Roll a dice with a specified number of sides.',
          inputSchema: z.object({ sides: z.number().int().min(2) })
      },
    async ({ sides }) => {
      const subject = auth.getSubject();
      const context = auth.getContext();

      if (!PLATONIC.includes(sides) && !context.scope.includes('roll:non-platonic')) {
        auth.requireScope(['roll:non-platonic']);
      }

      const result = 1 + Math.floor(Math.random() * sides);

      return { content: [{ type: 'text', text: `Hello ${subject.name || subject.id}, 🎲 you rolled a ${result}!` }] }
    }
  );

  return server;
});

//export default handler;
export default auth.authenticate(handler.fetch);
