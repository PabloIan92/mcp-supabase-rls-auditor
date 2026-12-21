import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { Actor } from 'apify';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

import {
    renderJson,
    renderMarkdown,
    scanFromText,
    scanProject,
} from './logic.js';
import {
    MAX_FILE_BYTES,
    attachBodySizeGuard,
    sanitizeErrorMessage,
} from './safe-io.js';

export const MAX_HTTP_BODY_BYTES = 128_000;

export { scanFromText };

const auditProjectInputSchema = z.object({
    projectPath: z.string().min(1).max(4096)
        .describe('Absolute path to an on-disk Supabase project directory inside the configured allowed roots.'),
    format: z.enum(['json', 'md']).default('json')
        .describe('Output format: "json" or "md".'),
}).strict();

const auditFromTextInputSchema = z.object({
    sqlFiles: z.record(z.string().min(1).max(512), z.string().max(MAX_FILE_BYTES))
        .describe('Map of relative .sql file paths (no ".." or leading "/") to SQL migration text.'),
    clientFiles: z.record(z.string().min(1).max(512), z.string().max(MAX_FILE_BYTES)).optional()
        .describe('Optional map of relative client file paths (.ts/.tsx/.js/.jsx or .env.example) to text.'),
    format: z.enum(['json', 'md']).default('json')
        .describe('Output format: "json" or "md".'),
}).strict();

function toolError(code, message) {
    return {
        isError: true,
        content: [{
            type: 'text',
            text: JSON.stringify({
                error: {
                    code,
                    message: sanitizeErrorMessage(message),
                },
            }),
        }],
    };
}

async function billAndReturn(eventName, result) {
    if (process.env.APIFY_IS_AT_HOME === '1' || process.env.ACTOR_TEST_PAY_PER_EVENT === 'true') {
        const charge = await Actor.charge({ eventName });
        if (charge.chargedCount !== 1) {
            const err = new Error('Pay-per-event budget exhausted; no result returned.');
            err.code = 'BILLING_LIMIT_EXCEEDED';
            throw err;
        }
    }
    return { content: [{ type: 'text', text: JSON.stringify(result) }], structuredContent: result };
}

async function executeTool(eventName, fn) {
    try {
        const result = await fn();
        return await billAndReturn(eventName, result);
    } catch (error) {
        const code = typeof error?.code === 'string' ? error.code : 'INVALID_INPUT';
        return toolError(code, error);
    }
}

export function createMcpServer({ allowedRoots } = {}) {
    const server = new McpServer({ name: 'supabase-rls-auditor', version: '1.0.0' });

    server.registerTool('audit_supabase_rls', {
        description:
            'Use this tool ONLY to statically audit an on-disk Supabase project directory inside allowed MCP roots '
            + 'for RLS gaps (RLS-001), permissive policies (RLS-002), SECURITY DEFINER search_path/auth issues (RPC-001), '
            + 'orphaned RPC calls (RPC-002), and leaked client secrets (SEC-001). '
            + 'Do NOT use this tool when SQL/client files are already provided inline as text strings—use audit_supabase_rls_from_text instead.',
        inputSchema: auditProjectInputSchema,
    }, async ({ projectPath, format }) => executeTool('supabase-rls-audit', () => {
        const findings = scanProject(projectPath, { allowedRoots });
        return format === 'json' ? JSON.parse(renderJson(findings)) : { markdown: renderMarkdown(findings), findings };
    }));

    server.registerTool('audit_supabase_rls_from_text', {
        description:
            'Use this tool ONLY to statically audit Supabase SQL migrations and client code passed directly as inline text strings '
            + 'without filesystem access. Checks RLS-001, RLS-002, RPC-001, RPC-002, and SEC-001. '
            + 'Do NOT use this tool to scan a local filesystem project directory—use audit_supabase_rls instead.',
        inputSchema: auditFromTextInputSchema,
    }, async ({ sqlFiles, clientFiles = {}, format }) => executeTool('supabase-rls-audit', () => {
        const findings = scanFromText(sqlFiles, clientFiles);
        return format === 'json' ? JSON.parse(renderJson(findings)) : { markdown: renderMarkdown(findings), findings };
    }));

    return server;
}

export async function startServer() {
    await Actor.init();
    const port = Number(process.env.ACTOR_WEB_SERVER_PORT ?? 3000);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid ACTOR_WEB_SERVER_PORT');
    const httpServer = http.createServer(async (req, res) => {
        if (req.url === '/health' && req.method === 'GET') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end('{"status":"ok"}');
            return;
        }
        if (req.url !== '/mcp') {
            res.writeHead(404).end();
            return;
        }
        if (req.method !== 'POST') {
            res.writeHead(405, { Allow: 'POST' }).end();
            return;
        }
        const declaredLength = Number(req.headers['content-length'] ?? 0);
        if (!Number.isFinite(declaredLength) || declaredLength < 0) {
            res.writeHead(400, { 'content-type': 'application/json' }).end('{"error":"Invalid Content-Length"}');
            return;
        }
        if (declaredLength > MAX_HTTP_BODY_BYTES) {
            res.writeHead(413, { 'content-type': 'application/json' }).end('{"error":"Payload too large"}');
            return;
        }
        const isOversize = attachBodySizeGuard(req, res, MAX_HTTP_BODY_BYTES);
        const mcp = createMcpServer();
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
        try {
            await mcp.connect(transport);
            await transport.handleRequest(req, res);
        } catch (error) {
            if (!isOversize()) {
                console.error('MCP request failed:', sanitizeErrorMessage(error));
                if (!res.headersSent) {
                    res.writeHead(500, { 'content-type': 'application/json' }).end('{"error":"Internal server error"}');
                }
            }
        } finally {
            await Promise.allSettled([transport.close(), mcp.close()]);
        }
    });
    httpServer.requestTimeout = 30000;
    httpServer.headersTimeout = 15000;
    httpServer.keepAliveTimeout = 5000;
    await new Promise((resolve, reject) => {
        httpServer.once('error', reject);
        httpServer.listen(port, '0.0.0.0', resolve);
    });
    console.log(`Supabase RLS Auditor MCP listening on port ${port}`);
    const shutdown = async () => {
        httpServer.close();
        await Actor.exit();
    };
    process.once('SIGTERM', shutdown);
    process.once('SIGINT', shutdown);
    return httpServer;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    startServer().catch((error) => { console.error(sanitizeErrorMessage(error)); process.exitCode = 1; });
}
