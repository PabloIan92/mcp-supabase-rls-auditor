import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

import { scanProject, scanFromText, renderJson, renderMarkdown } from './logic.js';
import { createMcpServer } from './main.js';
import {
    ExtensionNotAllowedError,
    MAX_FILE_BYTES,
    PathGuardError,
    PayloadTooLargeError,
    safeReadFile,
    sanitizeErrorMessage,
} from './safe-io.js';

async function withMcpClient(options, fn) {
    const server = createMcpServer(options);
    const client = new Client({ name: 'test-client', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
        return await fn(client);
    } finally {
        await Promise.allSettled([client.close(), server.close()]);
    }
}

function write(root, name, content) {
    const fullPath = path.join(root, name);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content, 'utf-8');
    return fullPath;
}

function ids(findings) {
    return findings.map(f => f.rule_id);
}

test('RLS-001 detects table without RLS enabled', () => {
    const tmp = fs.mkdtempSync('/tmp/supabase-test-');
    write(tmp, 'migrations/001.sql', 'CREATE TABLE public.notes (id int);\nCREATE TABLE public.tasks (id int);');
    write(tmp, 'migrations/002.sql', 'ALTER TABLE IF EXISTS public.notes ENABLE ROW LEVEL SECURITY;');
    const findings = scanProject(tmp);
    assert.deepEqual(findings.filter(f => f.rule_id === 'RLS-001').map(f => [f.file, f.line]), [['migrations/001.sql', 2]]);
    assert.ok(findings[0].fix.includes('ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;'));
    fs.rmSync(tmp, { recursive: true, force: true });
});

test('RLS-002 flags unrestricted policies and passes scoped ones', () => {
    const tmp = fs.mkdtempSync('/tmp/supabase-test-');
    write(tmp, 'migrations/001.sql', `
CREATE POLICY open_read ON public.notes FOR SELECT TO anon USING (true);
CREATE POLICY open_write ON public.notes FOR INSERT WITH CHECK (true);
CREATE POLICY own_read ON public.notes FOR SELECT TO authenticated USING (user_id = auth.uid());
`);
    const findings = scanProject(tmp).filter(f => f.rule_id === 'RLS-002');
    assert.equal(findings.length, 2);
    assert.ok(findings.every(f => f.fix.includes('TO authenticated') && f.fix.includes('auth.uid()')));
    fs.rmSync(tmp, { recursive: true, force: true });
});

test('RPC-001 requires search_path and auth guard on SECURITY DEFINER functions', () => {
    const tmp = fs.mkdtempSync('/tmp/supabase-test-');
    write(tmp, 'migrations/001.sql', `
CREATE FUNCTION public.unsafe() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN PERFORM 1; END;
$$;
CREATE FUNCTION public.safe() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Unauthorized'; END IF; END;
$$;
`);
    const findings = scanProject(tmp).filter(f => f.rule_id === 'RPC-001');
    assert.equal(findings.length, 1);
    assert.equal(findings[0].line, 2);
    assert.ok(findings[0].fix.includes('search_path'));
    fs.rmSync(tmp, { recursive: true, force: true });
});

test('RPC-002 tracks chronological drop and recreate of functions', () => {
    const tmp = fs.mkdtempSync('/tmp/supabase-test-');
    write(tmp, 'migrations/001_create.sql', "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;\nCREATE FUNCTION public.gone() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;");
    write(tmp, 'migrations/002_drop.sql', "DROP FUNCTION public.live();\nDROP FUNCTION public.gone();");
    write(tmp, 'migrations/003_recreate.sql', "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;");
    write(tmp, 'src/api.ts', "db.rpc('live')\ndb.rpc('gone')\ndb.rpc('never_created')");
    const findings = scanProject(tmp).filter(f => f.rule_id === 'RPC-002');
    assert.equal(findings.length, 2);
    const byLine = Object.fromEntries(findings.map(f => [f.line, f]));
    assert.ok(byLine[2].fix.includes('gone'));
    assert.ok(byLine[3].fix.includes('never_created'));
    fs.rmSync(tmp, { recursive: true, force: true });
});

test('SEC-001 redacts secrets in reports and validates .env.example placeholders', () => {
    const tmp = fs.mkdtempSync('/tmp/supabase-test-');
    write(tmp, 'src/client.ts', "const SUPABASE_SERVICE_ROLE_KEY = 'real-secret-value';\nconst role = 'service_role';\nconst token = 'eyJhbGciOiJIUzI1NiJ9.abc.def';");
    write(tmp, '.env.example', "VITE_API_SECRET=<your-secret>\nVITE_SERVICE_ROLE_KEY=actual-key\n");
    const findings = scanProject(tmp).filter(f => f.rule_id === 'SEC-001');
    assert.equal(findings.length, 4);
    const report = renderJson(findings);
    assert.ok(!report.includes('real-secret-value'));
    assert.ok(!report.includes('eyJhbGciOi'));
    assert.ok(!report.includes('actual-key'));
    fs.rmSync(tmp, { recursive: true, force: true });
});

test('Clean project with skipped directories produces no findings', () => {
    const tmp = fs.mkdtempSync('/tmp/supabase-test-');
    write(tmp, 'migrations/001.sql', 'CREATE TABLE public.notes (id int);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\nCREATE FUNCTION public.list_notes() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;');
    write(tmp, 'src/api.ts', "db.rpc('list_notes')");
    write(tmp, 'node_modules/bad.sql', 'CREATE TABLE public.exposed (id int);');
    write(tmp, 'dist/bad.ts', "const key = 'service_role'");
    const findings = scanProject(tmp);
    assert.equal(findings.length, 0);
    fs.rmSync(tmp, { recursive: true, force: true });
});

test('JSON and Markdown render correctly', () => {
    const tmp = fs.mkdtempSync('/tmp/supabase-test-');
    write(tmp, 'migrations/001.sql', 'CREATE TABLE public.notes (id int);');
    const findings = scanProject(tmp);
    const jsonData = JSON.parse(renderJson(findings));
    assert.deepEqual(jsonData.summary, { total: 1, critical: 1, high: 0 });
    assert.equal(jsonData.findings[0].file, 'migrations/001.sql');
    const markdown = renderMarkdown(findings);
    assert.ok(markdown.includes('RLS-001'));
    assert.ok(markdown.includes('migrations/001.sql:1'));
    fs.rmSync(tmp, { recursive: true, force: true });
});

test('scanFromText works with inline SQL and client files', () => {
    const findings = scanFromText(
        { 'migrations/001.sql': 'CREATE TABLE public.notes (id int);' },
        { 'src/api.ts': "db.rpc('missing_func')" }
    );
    assert.equal(findings.length, 2);
    assert.ok(ids(findings).includes('RLS-001'));
    assert.ok(ids(findings).includes('RPC-002'));
});

test('scanFromText handles function drop and recreate correctly', () => {
    const findings = scanFromText(
        {
            'migrations/001.sql': "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;",
            'migrations/002.sql': "DROP FUNCTION public.live();",
            'migrations/003.sql': "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;"
        },
        { 'src/api.ts': "db.rpc('live')" }
    );
    const rpc002 = findings.filter(f => f.rule_id === 'RPC-002');
    assert.equal(rpc002.length, 0);
});

test('safeReadFile blocks path traversal, symlink escapes, disallowed extensions, and oversize files', () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'supa-safe-io-'));
    const root = path.join(base, 'root');
    const outside = path.join(base, 'outside.sql');
    fs.mkdirSync(path.join(root, 'migrations'), { recursive: true });
    fs.writeFileSync(outside, 'CREATE TABLE public.leak (id int);', 'utf8');
    fs.writeFileSync(path.join(root, 'migrations/001.sql'), 'CREATE TABLE public.ok (id int);', 'utf8');
    fs.writeFileSync(path.join(root, '.env.example'), 'VITE_API_SECRET=<your-secret>\n', 'utf8');
    fs.writeFileSync(path.join(root, 'migrations/evil.sh'), 'rm -rf /', 'utf8');
    fs.writeFileSync(path.join(root, 'migrations/huge.sql'), 'a'.repeat(2048), 'utf8');
    fs.symlinkSync(outside, path.join(root, 'migrations/link.sql'));

    try {
        assert.match(safeReadFile(root, 'migrations/001.sql'), /public\.ok/);
        assert.match(safeReadFile(root, '.env.example'), /VITE_API_SECRET/);
        assert.throws(() => safeReadFile(root, '../outside.sql'), PathGuardError);
        assert.throws(() => safeReadFile(root, outside), PathGuardError);
        assert.throws(() => safeReadFile(root, 'migrations/link.sql'), PathGuardError);
        assert.throws(() => safeReadFile(root, 'migrations/evil.sh'), ExtensionNotAllowedError);
        assert.throws(() => safeReadFile(root, 'migrations/huge.sql', { maxBytes: 1024 }), PayloadTooLargeError);
    } finally {
        fs.rmSync(base, { recursive: true, force: true });
    }
});

test('scanProject enforces allowedRoots and blocks symlink escapes', () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'supa-roots-'));
    const allowed = path.join(base, 'allowed');
    const forbidden = path.join(base, 'forbidden');
    fs.mkdirSync(path.join(allowed, 'migrations'), { recursive: true });
    fs.mkdirSync(path.join(forbidden, 'migrations'), { recursive: true });
    fs.writeFileSync(path.join(forbidden, 'migrations/001.sql'), 'CREATE TABLE public.secret (id int);', 'utf8');
    fs.writeFileSync(path.join(allowed, 'migrations/001.sql'), 'CREATE TABLE public.ok (id int);', 'utf8');

    try {
        assert.throws(() => scanProject(forbidden, { allowedRoots: [allowed] }), PathGuardError);
        const okFindings = scanProject(allowed, { allowedRoots: [allowed] });
        assert.equal(okFindings.length, 1);

        fs.symlinkSync(
            path.join(forbidden, 'migrations/001.sql'),
            path.join(allowed, 'migrations/002_escape.sql'),
        );
        assert.throws(() => scanProject(allowed, { allowedRoots: [allowed] }), PathGuardError);
    } finally {
        fs.rmSync(base, { recursive: true, force: true });
    }
});

test('MCP tools enforce strict schemas, mutually exclusive descriptions, and structured isError: true', async () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'supa-mcp-'));
    const allowed = path.join(base, 'allowed');
    const outside = path.join(base, 'outside');
    fs.mkdirSync(path.join(allowed, 'migrations'), { recursive: true });
    fs.mkdirSync(path.join(outside, 'migrations'), { recursive: true });
    fs.writeFileSync(path.join(allowed, 'migrations/001.sql'), 'CREATE TABLE public.notes (id int);', 'utf8');

    try {
        await withMcpClient({ allowedRoots: [allowed] }, async (client) => {
            const { tools } = await client.listTools();
            assert.equal(tools.length, 2);
            for (const tool of tools) {
                assert.equal(tool.inputSchema.additionalProperties, false, `${tool.name} must forbid additionalProperties`);
                assert.match(tool.description, /Do NOT use this tool/i, `${tool.name} must state when NOT to call it`);
            }

            const happyDisk = await client.callTool({
                name: 'audit_supabase_rls',
                arguments: { projectPath: allowed, format: 'json' },
            });
            assert.ok(!happyDisk.isError);
            assert.equal(happyDisk.structuredContent.summary.total, 1);

            const happyText = await client.callTool({
                name: 'audit_supabase_rls_from_text',
                arguments: {
                    sqlFiles: { 'migrations/001.sql': 'CREATE TABLE public.notes (id int);' },
                    format: 'json',
                },
            });
            assert.ok(!happyText.isError);
            assert.equal(happyText.structuredContent.summary.total, 1);

            const outsideRoot = await client.callTool({
                name: 'audit_supabase_rls',
                arguments: { projectPath: outside, format: 'json' },
            });
            assert.equal(outsideRoot.isError, true);
            assert.equal(JSON.parse(outsideRoot.content[0].text).error.code, 'PATH_OUTSIDE_ROOT');

            const extraProp = await client.callTool({
                name: 'audit_supabase_rls_from_text',
                arguments: {
                    sqlFiles: { 'migrations/001.sql': 'CREATE TABLE public.notes (id int);' },
                    unexpectedKey: true,
                },
            });
            assert.equal(extraProp.isError, true);

            const traversalKey = await client.callTool({
                name: 'audit_supabase_rls_from_text',
                arguments: {
                    sqlFiles: { '../etc/passwd.sql': 'CREATE TABLE public.notes (id int);' },
                },
            });
            assert.equal(traversalKey.isError, true);
            assert.equal(JSON.parse(traversalKey.content[0].text).error.code, 'PATH_OUTSIDE_ROOT');

            const badExt = await client.callTool({
                name: 'audit_supabase_rls_from_text',
                arguments: {
                    sqlFiles: { 'migrations/evil.sh': 'echo hi' },
                },
            });
            assert.equal(badExt.isError, true);
            assert.equal(JSON.parse(badExt.content[0].text).error.code, 'EXTENSION_NOT_ALLOWED');

            const oversize = await client.callTool({
                name: 'audit_supabase_rls_from_text',
                arguments: {
                    sqlFiles: { 'migrations/big.sql': 'a'.repeat(MAX_FILE_BYTES + 10) },
                },
            });
            assert.equal(oversize.isError, true);
        });
    } finally {
        fs.rmSync(base, { recursive: true, force: true });
    }
});

test('sanitizeErrorMessage redacts JWTs and secrets without leaking stacktraces', () => {
    const msg = sanitizeErrorMessage(
        'Error with eyJhbGciOiJIUzI1NiJ9.payload.sig and SUPABASE_SERVICE_ROLE_KEY=real_secret_value\n    at src/main.js:42'
    );
    assert.ok(!msg.includes('eyJhbGciOi'));
    assert.ok(!msg.includes('real_secret_value'));
    assert.ok(!msg.includes('src/main.js:42'));
});