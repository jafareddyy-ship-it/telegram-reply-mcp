import { config as dotenvConfig } from 'dotenv';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { registerTools } from './tools/index.js';
import { logger } from './logger.js';

dotenvConfig();

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const TOKEN = process.env.MCP_AUTH_TOKEN || '';

if (!TOKEN || TOKEN.length < 32) {
  throw new Error('MCP_AUTH_TOKEN is required and must be at least 32 characters.');
}

const sessions = new Map<string, { server: McpServer; transport: StreamableHTTPServerTransport }>();

function authorized(req: IncomingMessage): boolean {
  const header = req.headers.authorization || '';
  const supplied = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!supplied || supplied.length !== TOKEN.length) return false;
  return timingSafeEqual(Buffer.from(supplied), Buffer.from(TOKEN));
}

function json(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

async function handleMcp(req: IncomingMessage, res: ServerResponse) {
  if (!authorized(req)) return json(res, 401, { error: 'unauthorized' });
  const sessionId = req.headers['mcp-session-id'] as string | undefined;
  let entry = sessionId ? sessions.get(sessionId) : undefined;

  if (!entry && req.method === 'POST') {
    const server = new McpServer({ name: 'unified-telegram-mcp', version: '1.0.0' });
    registerTools(server);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => sessions.set(id, { server, transport }),
    });
    transport.onclose = () => {
      const id = transport.sessionId;
      if (id) sessions.delete(id);
    };
    await server.connect(transport);
    entry = { server, transport };
    await transport.handleRequest(req, res);
    return;
  }

  if (!entry) return json(res, 404, { error: 'session_not_found' });
  await entry.transport.handleRequest(req, res);
}

const httpServer = createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname === '/health' && req.method === 'GET') return json(res, 200, { status: 'ok' });
  if (url.pathname !== '/mcp') return json(res, 404, { error: 'not_found' });
  try {
    await handleMcp(req, res);
  } catch (error) {
    logger.error('Remote MCP request failed', error as Error);
    if (!res.headersSent) json(res, 500, { error: 'internal_error' });
    else res.end();
  }
});

httpServer.listen(PORT, HOST, () => {
  logger.info(`Remote MCP listening on ${HOST}:${PORT}/mcp`);
});
