import { config as dotenvConfig } from 'dotenv';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { registerTools } from './tools/index.js';
import { logger } from './logger.js';
import { loginStart, loginSubmitCode, loginSubmitPassword, credentialsStatus } from './telegram.js';

dotenvConfig();

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const TOKEN = process.env.MCP_AUTH_TOKEN || '';

if (!TOKEN || TOKEN.length < 32) {
  throw new Error('MCP_AUTH_TOKEN is required and must be at least 32 characters.');
}

const authFlows = new Map<string, 'code' | 'password'>();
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
    let transport!: StreamableHTTPServerTransport;
    transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id: string): void => { sessions.set(id, { server, transport }); },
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
  if (url.pathname.startsWith('/auth/') && req.method === 'POST') {
    if (!authorized(req)) return json(res, 401, { error: 'unauthorized' });
    try {
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of req) {
        const part = Buffer.from(chunk);
        size += part.length;
        if (size > 8192) return json(res, 413, { error: 'payload_too_large' });
        chunks.push(part);
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      const flow = String(body.flow || '');
      if (url.pathname === '/auth/start') {
        if (credentialsStatus().source === 'missing') return json(res, 400, { error: 'Telegram API credentials are not configured on the service.' });
        const id = randomUUID();
        await loginStart(id, String(body.phone || ''));
        authFlows.set(id, 'code');
        return json(res, 200, { flow: id, next: 'code' });
      }
      if (!flow || !authFlows.has(flow)) return json(res, 400, { error: 'invalid_or_expired_flow' });
      if (url.pathname === '/auth/code') {
        const result = await loginSubmitCode(flow, String(body.code || ''));
        if (result.status === 'password_needed') {
          authFlows.set(flow, 'password');
          return json(res, 200, { next: 'password' });
        }
        authFlows.delete(flow);
        return json(res, 200, { signed_in: true, account: { id: result.account.id, username: result.account.username } });
      }
      if (url.pathname === '/auth/password') {
        if (authFlows.get(flow) !== 'password') return json(res, 400, { error: 'password_not_requested' });
        const result = await loginSubmitPassword(flow, String(body.password || ''));
        authFlows.delete(flow);
        return json(res, 200, { signed_in: true, account: { id: result.account.id, username: result.account.username } });
      }
      return json(res, 404, { error: 'not_found' });
    } catch (error) {
      logger.warn('Remote Telegram sign-in failed', (error as Error).message);
      return json(res, 400, { error: 'sign_in_failed', message: (error as Error).message });
    }
  }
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
