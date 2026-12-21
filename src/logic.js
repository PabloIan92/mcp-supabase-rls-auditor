/** Static project scanner for Supabase RLS, RPC, and client secret auditing. */

import fs from 'node:fs';
import path from 'node:path';

import {
    ALLOWED_FILENAMES,
    CLIENT_EXTENSIONS,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_INLINE_FILES,
    MAX_INLINE_TOTAL_BYTES,
    MAX_TOTAL_BYTES,
    PayloadTooLargeError,
    SQL_EXTENSIONS,
    assertWithinAllowedRoots,
    safeReadFile,
    validateVirtualRelativePath,
} from './safe-io.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build']);
const IDENT = '(?:(?:"[^"]+"|[A-Za-z_][\\w$]*)\\.)?(?:"[^"]+"|[A-Za-z_][\\w$]*)';

const TABLE_CREATE = new RegExp(`\\bCREATE\\s+(?:UNLOGGED\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(public\\.(?:"[^"]+"|[\\w]+))(?=\\s|\\()`, 'gi');
const TABLE_ENABLE = new RegExp(`\\bALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?(public\\.(?:"[^"]+"|[\\w]+))\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY\\b`, 'gi');
const POLICY_CREATE = new RegExp(`\\bCREATE\\s+POLICY\\s+("[^"]+"|[\\w]+)\\s+ON\\s+(${IDENT})\\b`, 'i');
const TRUE_CLAUSE = new RegExp(`\\b(?:USING|WITH\\s+CHECK)\\s*\\(\\s*true\\s*\\)`, 'i');
const FUNCTION_CREATE = new RegExp(`\\bCREATE\\s+(?:OR\\s+REPLACE\\s+)?FUNCTION\\s+(${IDENT})\\s*\\(`, 'i');
const FUNCTION_DROP = new RegExp(`\\bDROP\\s+FUNCTION\\s+(?:IF\\s+EXISTS\\s+)?(${IDENT})(?=\\s|\\(|;|$)`, 'i');
const RPC_CALL = new RegExp(`\\.rpc\\s*\\(\\s*[\\'\"]([A-Za-z_][\\w$]*)[\\'\\"]`, 'gi');
const SECRET_NAME = new RegExp(`\\b(?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*)\\b`, 'i');
const JWT = new RegExp(`eyJhbGciOi[A-Za-z0-9_\\-]+(?:\\.[A-Za-z0-9_\\-]+){1,2}`);
const SERVICE_ROLE = new RegExp(`\\bservice_role\\b`, 'i');
const PLACEHOLDER = new RegExp(`^(?:[<\\{\\[]|(?:your|example|sample|placeholder|changeme|xxx|replace|dummy)\\b)`, 'i');

const RULES = {
    'RLS-001': { severity: 'CRITICAL', title: 'Public table has RLS disabled', fix: 'ALTER TABLE public.{name} ENABLE ROW LEVEL SECURITY;' },
    'RLS-002': { severity: 'HIGH', title: 'Policy grants unrestricted access', fix: 'Replace the policy with a scoped role and row predicate, for example: CREATE POLICY {name} ON {table} FOR SELECT TO authenticated USING (user_id = auth.uid()); For writes, use WITH CHECK (user_id = auth.uid()).' },
    'RPC-001': { severity: 'HIGH', title: 'SECURITY DEFINER function lacks a search path or authorization guard', fix: 'In the function definition, add SET search_path = public, pg_temp and reject unauthorized callers, for example: IF auth.uid() IS NULL THEN RAISE EXCEPTION \'Unauthorized\'; END IF; Restrict EXECUTE to intended roles.' },
    'RPC-002': { severity: 'HIGH', title: 'Frontend calls a missing RPC function', fix: 'Create or recreate public.{name} in a later migration, or change the frontend .rpc(\'{name}\', ...) call to an existing function name.' },
    'SEC-001': { severity: 'CRITICAL', title: 'Potential secret exposed in client material', fix: 'Remove the credential from client code and .env.example. Keep the service role key in a server-only environment variable, never a VITE_ variable. Rotate any credential that was committed.' },
};

function name(value) {
    return value.replace(/"/g, '').toLowerCase();
}

function baseName(value) {
    return name(value).split('.').pop();
}

function lineNumber(text, offset) {
    return text.substring(0, offset).split('\n').length;
}

function snippet(text, offset) {
    const lines = text.split('\n');
    const lineIdx = lineNumber(text, offset) - 1;
    let line = lines[lineIdx]?.trim() ?? '';
    line = line.replace(JWT, '<redacted JWT>');
    line = line.replace(
        /((?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*)\s*[:=]\s*)([^\s,;]+)/gi,
        '$1<redacted>'
    );
    return line.slice(0, 240);
}

function makeFinding(ruleId, relPosixPath, text, offset, fixFields = {}) {
    const rule = RULES[ruleId];
    return {
        rule_id: ruleId,
        severity: rule.severity,
        title: rule.title,
        file: relPosixPath,
        line: lineNumber(text, offset),
        snippet: snippet(text, offset),
        fix: rule.fix.replace(/{(\w+)}/g, (_, key) => fixFields[key] ?? `{${key}}`),
    };
}

function sqlStatements(text) {
    const chars = text.split('');
    const starts = [0];
    let i = 0;
    let state = 'normal';
    let tag = '';

    while (i < text.length) {
        const pair = text.slice(i, i + 2);
        if (state === 'line') {
            if (text[i] === '\n') state = 'normal';
            else chars[i] = ' ';
        } else if (state === 'block') {
            if (pair === '*/') {
                chars[i] = ' ';
                chars[i + 1] = ' ';
                i += 2;
                state = 'normal';
                continue;
            }
            if (text[i] !== '\n') chars[i] = ' ';
        } else if (state === 'single') {
            if (text[i] === "'") {
                if (text.slice(i, i + 2) === "''") {
                    i += 2;
                    continue;
                }
                state = 'normal';
            }
        } else if (state === 'double') {
            if (text[i] === '"') {
                if (text.slice(i, i + 2) === '""') {
                    i += 2;
                    continue;
                }
                state = 'normal';
            }
        } else if (state === 'dollar') {
            if (text.startsWith(tag, i)) {
                i += tag.length;
                state = 'normal';
                continue;
            }
        } else if (pair === '--') {
            chars[i] = ' ';
            chars[i + 1] = ' ';
            i += 2;
            state = 'line';
            continue;
        } else if (pair === '/*') {
            chars[i] = ' ';
            chars[i + 1] = ' ';
            i += 2;
            state = 'block';
            continue;
        } else if (text[i] === "'") {
            state = 'single';
        } else if (text[i] === '"') {
            state = 'double';
        } else if (text[i] === '$') {
            const match = text.slice(i).match(/\$[A-Za-z_][\w]*\$|\$\$/);
            if (match) {
                tag = match[0];
                i += tag.length;
                state = 'dollar';
                continue;
            }
        } else if (text[i] === ';') {
            starts.push(i + 1);
        }
        i++;
    }
    const clean = chars.join('');
    const result = [];
    for (let j = 0; j < starts.length; j++) {
        const start = starts[j];
        const end = starts[j + 1] ?? clean.length;
        const stmt = clean.slice(start, end);
        if (stmt.trim()) result.push([start, stmt]);
    }
    return result;
}

function getFiles(root, maxFiles = MAX_FILES) {
    const sql = [];
    const client = [];

    function walk(dir) {
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
            if (sql.length + client.length > maxFiles) {
                throw new PayloadTooLargeError(`Project exceeds maximum allowed ${maxFiles} scannable files.`);
            }
            const fullPath = path.join(dir, entry.name);
            if (entry.isDirectory()) {
                if (!SKIP_DIRS.has(entry.name)) {
                    walk(fullPath);
                }
            } else {
                const relPath = path.relative(root, fullPath);
                const ext = path.extname(entry.name).toLowerCase();
                if (SQL_EXTENSIONS.has(ext)) {
                    sql.push(relPath);
                } else if (relPath === '.env.example') {
                    client.push(relPath);
                } else if (CLIENT_EXTENSIONS.has(ext) && relPath.split(path.sep).slice(0, -1).includes('src')) {
                    client.push(relPath);
                }
            }
        }
    }
    walk(root);
    sql.sort((a, b) => path.basename(a).toLowerCase().localeCompare(path.basename(b).toLowerCase()) || a.toLowerCase().localeCompare(b.toLowerCase()));
    client.sort((a, b) => a.localeCompare(b));
    return [sql, client];
}

function secretOffsets(text, isEnvExample) {
    const offsets = [];
    const lines = text.split('\n');
    let offset = 0;
    for (const line of lines) {
        if (line.trim() && !/^\s*(#|\/\/|\/\*|\*)/.test(line)) {
            const jwtMatch = line.match(JWT);
            if (jwtMatch) {
                offsets.push(offset + jwtMatch.index);
            } else {
                const secretMatch = line.match(SECRET_NAME);
                const roleMatch = line.match(SERVICE_ROLE);
                if (isEnvExample) {
                    if (secretMatch) {
                        const after = line.slice(secretMatch.index + secretMatch[0].length);
                        const assignment = after.match(/=\s*['"]?([^'"\s#]+)/);
                        if (assignment && !PLACEHOLDER.test(assignment[1])) {
                            offsets.push(offset + secretMatch.index);
                        }
                    }
                } else if (secretMatch || roleMatch) {
                    const match = secretMatch ?? roleMatch;
                    offsets.push(offset + match.index);
                }
            }
        }
        offset += line.length + 1;
    }
    return offsets;
}

function runAuditOnPairs(sqlPairs, clientPairs) {
    const findings = [];
    const tables = [];
    const enabled = new Set();
    const functions = new Set();

    for (const [relPosixPath, text] of sqlPairs) {
        for (const [start, statement] of sqlStatements(text)) {
            for (const match of statement.matchAll(TABLE_CREATE)) {
                tables.push([relPosixPath, text, start + match.index, name(match[1])]);
            }
            for (const match of statement.matchAll(TABLE_ENABLE)) {
                enabled.add(name(match[1]));
            }
            const policyMatch = statement.match(POLICY_CREATE);
            if (policyMatch && TRUE_CLAUSE.test(statement)) {
                const toRolesMatch = statement.match(/\bTO\s+([^\n]+?)(?=\bUSING\b|\bWITH\s+CHECK\b|;|$)/i);
                const roles = toRolesMatch
                    ? new Set(toRolesMatch[1].split(/[\s,]+/).map((r) => r.trim().toLowerCase()).filter(Boolean))
                    : new Set();
                if (!roles.has('authenticated') || Array.from(roles).some((r) => ['anon', 'public'].includes(r))) {
                    findings.push(makeFinding('RLS-002', relPosixPath, text, start + policyMatch.index, {
                        name: policyMatch[1],
                        table: policyMatch[2],
                    }));
                }
            }
            const createdMatch = statement.match(FUNCTION_CREATE);
            const droppedMatch = statement.match(FUNCTION_DROP);
            if (createdMatch) {
                const funcName = baseName(createdMatch[1]);
                functions.add(funcName);
                if (/\bSECURITY\s+DEFINER\b/i.test(statement)) {
                    const hasPath = /\bSET\s+search_path\s*(?:=|TO)\s*[^;\n]+/i.test(statement);
                    const hasGuard = /auth\.uid\s*\(|current_user_role\b|auth\.role\s*\(|current_setting\s*\(\s*['"]request\.jwt/i.test(statement);
                    if (!(hasPath && hasGuard)) {
                        findings.push(makeFinding('RPC-001', relPosixPath, text, start + createdMatch.index));
                    }
                }
            } else if (droppedMatch) {
                functions.delete(baseName(droppedMatch[1]));
            }
        }
    }

    for (const [relPosixPath, text, offset, tableName] of tables) {
        if (!enabled.has(tableName)) {
            findings.push(makeFinding('RLS-001', relPosixPath, text, offset, { name: tableName.split('.').pop() }));
        }
    }

    for (const [relPosixPath, text] of clientPairs) {
        const isEnvExample = path.posix.basename(relPosixPath) === '.env.example';
        for (const offset of secretOffsets(text, isEnvExample)) {
            findings.push(makeFinding('SEC-001', relPosixPath, text, offset));
        }
        if (!isEnvExample) {
            for (const match of text.matchAll(RPC_CALL)) {
                const funcName = match[1].toLowerCase();
                if (!functions.has(funcName)) {
                    findings.push(makeFinding('RPC-002', relPosixPath, text, match.index, { name: funcName }));
                }
            }
        }
    }

    findings.sort((a, b) => a.rule_id.localeCompare(b.rule_id) || a.file.localeCompare(b.file) || a.line - b.line || a.snippet.localeCompare(b.snippet));
    return findings;
}

export function scanProject(
    target,
    {
        allowedRoots = undefined,
        maxFileBytes = MAX_FILE_BYTES,
        maxTotalBytes = MAX_TOTAL_BYTES,
        maxFiles = MAX_FILES,
    } = {},
) {
    const root = assertWithinAllowedRoots(target, allowedRoots);
    const [sqlRelPaths, clientRelPaths] = getFiles(root, maxFiles);
    let totalBytes = 0;

    const sqlPairs = sqlRelPaths.map((relPath) => {
        const text = safeReadFile(root, relPath, {
            allowedExtensions: SQL_EXTENSIONS,
            allowedFilenames: new Set(),
            maxBytes: maxFileBytes,
        });
        totalBytes += Buffer.byteLength(text, 'utf8');
        if (totalBytes > maxTotalBytes) {
            throw new PayloadTooLargeError(`Total scanned content exceeds ${maxTotalBytes} bytes limit.`);
        }
        return [relPath.split(path.sep).join('/'), text];
    });

    const clientPairs = clientRelPaths.map((relPath) => {
        const text = safeReadFile(root, relPath, {
            allowedExtensions: CLIENT_EXTENSIONS,
            allowedFilenames: ALLOWED_FILENAMES,
            maxBytes: maxFileBytes,
        });
        totalBytes += Buffer.byteLength(text, 'utf8');
        if (totalBytes > maxTotalBytes) {
            throw new PayloadTooLargeError(`Total scanned content exceeds ${maxTotalBytes} bytes limit.`);
        }
        return [relPath.split(path.sep).join('/'), text];
    });

    return runAuditOnPairs(sqlPairs, clientPairs);
}

export function scanFromText(
    sqlFiles,
    clientFiles = {},
    {
        maxFiles = MAX_INLINE_FILES,
        maxFileBytes = MAX_FILE_BYTES,
        maxTotalBytes = MAX_INLINE_TOTAL_BYTES,
    } = {},
) {
    if (!sqlFiles || typeof sqlFiles !== 'object' || Array.isArray(sqlFiles)) {
        throw new Error('sqlFiles must be an object mapping relative .sql paths to string contents.');
    }
    if (!clientFiles || typeof clientFiles !== 'object' || Array.isArray(clientFiles)) {
        throw new Error('clientFiles must be an object mapping relative client paths to string contents.');
    }

    const sqlEntries = Object.entries(sqlFiles);
    const clientEntries = Object.entries(clientFiles);
    if (sqlEntries.length + clientEntries.length > maxFiles) {
        throw new PayloadTooLargeError(`Inline audit exceeds maximum allowed ${maxFiles} files.`);
    }

    let totalBytes = 0;
    const sqlPairs = [];
    for (const [relPath, text] of sqlEntries) {
        const safePath = validateVirtualRelativePath(relPath, {
            allowedExtensions: SQL_EXTENSIONS,
            allowedFilenames: new Set(),
        });
        if (typeof text !== 'string') {
            throw new Error(`SQL file content for "${safePath}" must be a string.`);
        }
        const size = Buffer.byteLength(text, 'utf8');
        if (size > maxFileBytes) {
            throw new PayloadTooLargeError(`SQL file "${safePath}" exceeds ${maxFileBytes} bytes limit.`);
        }
        totalBytes += size;
        if (totalBytes > maxTotalBytes) {
            throw new PayloadTooLargeError(`Inline payload exceeds total ${maxTotalBytes} bytes limit.`);
        }
        sqlPairs.push([safePath, text]);
    }

    const clientPairs = [];
    for (const [relPath, text] of clientEntries) {
        const safePath = validateVirtualRelativePath(relPath, {
            allowedExtensions: CLIENT_EXTENSIONS,
            allowedFilenames: ALLOWED_FILENAMES,
        });
        if (typeof text !== 'string') {
            throw new Error(`Client file content for "${safePath}" must be a string.`);
        }
        const size = Buffer.byteLength(text, 'utf8');
        if (size > maxFileBytes) {
            throw new PayloadTooLargeError(`Client file "${safePath}" exceeds ${maxFileBytes} bytes limit.`);
        }
        totalBytes += size;
        if (totalBytes > maxTotalBytes) {
            throw new PayloadTooLargeError(`Inline payload exceeds total ${maxTotalBytes} bytes limit.`);
        }
        clientPairs.push([safePath, text]);
    }

    return runAuditOnPairs(sqlPairs, clientPairs);
}

export function renderJson(findings) {
    const counts = { CRITICAL: 0, HIGH: 0 };
    for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
    return JSON.stringify({
        summary: { total: findings.length, critical: counts.CRITICAL, high: counts.HIGH },
        findings: findings.map((f) => ({ ...f })),
    }, null, 2) + '\n';
}

export function renderMarkdown(findings) {
    const counts = { CRITICAL: 0, HIGH: 0 };
    for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const lines = [
        '# Supabase RLS & Vibe-Code Security Audit',
        '',
        `**Findings:** ${findings.length} · **Critical:** ${counts.CRITICAL} · **High:** ${counts.HIGH}`,
        '',
    ];
    if (findings.length === 0) {
        lines.push('No findings detected.', '');
    }
    for (const f of findings) {
        lines.push(
            `## ${f.rule_id} · ${f.severity} · ${f.title}`,
            '',
            `**Location:** \`${f.file}:${f.line}\``,
            '',
            '**Snippet:**',
            '',
            '```text',
            f.snippet.replace(/```/g, '` ` `'),
            '```',
            '',
            `**Fix:** ${f.fix}`,
            ''
        );
    }
    return lines.join('\n');
}
