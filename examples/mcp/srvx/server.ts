console.log("SRVX MCP!");

export default {
  fetch(req: Request) {
    return Response.json({ hello: "world!" })
  }
};
