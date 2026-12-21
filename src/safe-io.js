import fs from 'node:fs';
import path from 'node:path';

export const SQL_EXTENSIONS = new Set(['.sql']);
export const CLIENT_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx']);
export const ALLOWED_FILENAMES = new Set(['.env.example']);
export const DEFAULT_ALLOWED_EXTENSIONS = new Set([...SQL_EXTENSIONS, ...CLIENT_EXTENSIONS]);

export const MAX_FILE_BYTES = 262_144;
export const MAX_TOTAL_BYTES = 2_097_152;
export const MAX_FILES = 500;
export const MAX_INLINE_FILES = 200;
export const MAX_INLINE_TOTAL_BYTES = 524_288;

export class PathGuardError extends Error {
    constructor(message) {
        super(message);
        this.name = 'PathGuardError';
        this.code = 'PATH_OUTSIDE_ROOT';
    }
}

export class ExtensionNotAllowedError extends Error {
    constructor(message) {
        super(message);
        this.name = 'ExtensionNotAllowedError';
        this.code = 'EXTENSION_NOT_ALLOWED';
    }
}

export class PayloadTooLargeError extends Error {
    constructor(message) {
        super(message);
        this.name = 'PayloadTooLargeError';
        this.code = 'PAYLOAD_TOO_LARGE';
    }
}

function isWithinOrEqual(baseDir, targetPath) {
    const rel = path.relative(baseDir, targetPath);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function isStrictlyInside(baseDir, targetPath) {
    const rel = path.relative(baseDir, targetPath);
    return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function isExtensionAllowed(filePath, allowedExtensions, allowedFilenames) {
    const baseName = path.basename(filePath);
    if (allowedFilenames.has(baseName)) return true;
    const ext = path.extname(filePath).toLowerCase();
    return allowedExtensions.has(ext);
}

/**
 * Parse configured allowed roots from explicit array or MCP_ALLOWED_ROOTS env var.
 */
export function resolveAllowedRoots(allowedRoots) {
    if (Array.isArray(allowedRoots) && allowedRoots.length > 0) {
        return allowedRoots.filter((r) => typeof r === 'string' && r.trim().length > 0);
    }
    const raw = process.env.MCP_ALLOWED_ROOTS;
    if (!raw || !raw.trim()) return null;
    const parts = raw.split(path.delimiter).map((s) => s.trim()).filter(Boolean);
    return parts.length > 0 ? parts : null;
}

/**
 * Ensure a project directory resolves strictly within at least one configured allowed root.
 */
export function assertWithinAllowedRoots(targetDir, allowedRoots) {
    if (typeof targetDir !== 'string' || !targetDir.trim() || targetDir.includes('\0')) {
        throw new PathGuardError('Invalid target directory path.');
    }
    const resolvedTarget = path.resolve(targetDir);
    if (!fs.existsSync(resolvedTarget) || !fs.statSync(resolvedTarget).isDirectory()) {
        throw new Error(`Target is not a directory: ${targetDir}`);
    }
    const realTarget = fs.realpathSync(resolvedTarget);
    const roots = resolveAllowedRoots(allowedRoots);
    if (roots) {
        const ok = roots.some((root) => {
            const resolvedRoot = path.resolve(root);
            if (!fs.existsSync(resolvedRoot)) return false;
            const realRoot = fs.realpathSync(resolvedRoot);
            return isWithinOrEqual(realRoot, realTarget);
        });
        if (!ok) {
            throw new PathGuardError('Target directory is outside allowed MCP roots.');
        }
    }
    return realTarget;
}

/**
 * Safely read a UTF-8 file constrained inside an allowed root directory (MCP Roots guard).
 */
export function safeReadFile(
    rootDir,
    relPath,
    {
        allowedExtensions = DEFAULT_ALLOWED_EXTENSIONS,
        allowedFilenames = ALLOWED_FILENAMES,
        maxBytes = MAX_FILE_BYTES,
    } = {},
) {
    if (typeof rootDir !== 'string' || !rootDir.trim() || rootDir.includes('\0')) {
        throw new PathGuardError('Invalid root directory.');
    }
    if (typeof relPath !== 'string' || !relPath.trim() || relPath.includes('\0')) {
        throw new PathGuardError('Invalid relative file path.');
    }
    if (path.isAbsolute(relPath)) {
        throw new PathGuardError('Absolute paths are not allowed; provide a path relative to the allowed root.');
    }

    const resolvedRoot = path.resolve(rootDir);
    if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
        throw new PathGuardError('Allowed root directory does not exist.');
    }
    const realRoot = fs.realpathSync(resolvedRoot);
    const lexicalTarget = path.resolve(realRoot, relPath);
    if (!isStrictlyInside(realRoot, lexicalTarget)) {
        throw new PathGuardError('Path escapes allowed root directory.');
    }

    if (!isExtensionAllowed(lexicalTarget, allowedExtensions, allowedFilenames)) {
        const ext = path.extname(lexicalTarget).toLowerCase() || path.basename(lexicalTarget);
        throw new ExtensionNotAllowedError(`File extension "${ext}" is not allowed.`);
    }

    if (!fs.existsSync(lexicalTarget)) {
        throw new PathGuardError('Target file does not exist inside allowed root.');
    }
    const realTarget = fs.realpathSync(lexicalTarget);
    if (!isStrictlyInside(realRoot, realTarget)) {
        throw new PathGuardError('Resolved symlink escapes allowed root directory.');
    }

    if (!isExtensionAllowed(realTarget, allowedExtensions, allowedFilenames)) {
        const ext = path.extname(realTarget).toLowerCase() || path.basename(realTarget);
        throw new ExtensionNotAllowedError(`Resolved file extension "${ext}" is not allowed.`);
    }

    const stat = fs.statSync(realTarget);
    if (!stat.isFile()) {
        throw new PathGuardError('Target path is not a regular file.');
    }
    if (stat.size > maxBytes) {
        throw new PayloadTooLargeError(`File exceeds maximum allowed size of ${maxBytes} bytes.`);
    }

    return fs.readFileSync(realTarget, { encoding: 'utf8' });
}

/**
 * Validate relative virtual filenames supplied in inline text maps (sqlFiles / clientFiles).
 */
export function validateVirtualRelativePath(
    relPath,
    {
        allowedExtensions = DEFAULT_ALLOWED_EXTENSIONS,
        allowedFilenames = ALLOWED_FILENAMES,
    } = {},
) {
    if (typeof relPath !== 'string' || !relPath.trim() || relPath.length > 512 || relPath.includes('\0')) {
        throw new PathGuardError('Invalid virtual file path.');
    }
    if (relPath.startsWith('/') || relPath.startsWith('\\') || /^[A-Za-z]:/.test(relPath)) {
        throw new PathGuardError(`Absolute path not allowed: ${relPath}`);
    }
    const segments = relPath.replace(/\\/g, '/').split('/');
    if (segments.some((seg) => seg === '..')) {
        throw new PathGuardError(`Path traversal segment not allowed: ${relPath}`);
    }
    const normalized = path.posix.normalize(relPath.replace(/\\/g, '/'));
    if (normalized === '.' || normalized.startsWith('..')) {
        throw new PathGuardError(`Path escapes virtual root: ${relPath}`);
    }
    if (!isExtensionAllowed(normalized, allowedExtensions, allowedFilenames)) {
        const ext = path.extname(normalized).toLowerCase() || path.basename(normalized);
        throw new ExtensionNotAllowedError(`File extension "${ext}" is not allowed.`);
    }
    return normalized;
}

/**
 * Redact secrets/JWTs and strip stacktraces before returning errors to MCP clients.
 */
export function sanitizeErrorMessage(input) {
    const raw = input instanceof Error ? input.message : String(input ?? 'Unknown error');
    const firstLine = raw.split(/\r?\n/)[0] ?? 'Tool execution failed';
    return firstLine
        .replace(/eyJhbGciOi[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,2}/g, '<redacted-jwt>')
        .replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 <redacted>')
        .replace(/\b(?:sk|pk|rk|api|tok)_[A-Za-z0-9_-]{8,}\b/gi, '<redacted-key>')
        .replace(/((?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*|password|secret|token|api[_-]?key)\s*[:=]\s*)([^\s,;]+)/gi, '$1<redacted>')
        .slice(0, 240);
}

/**
 * Enforce a hard byte ceiling on incoming HTTP request bodies (protects chunked requests without Content-Length).
 */
export function attachBodySizeGuard(req, res, maxBytes) {
    let bytesReceived = 0;
    let exceeded = false;
    req.on('data', (chunk) => {
        bytesReceived += chunk.length;
        if (bytesReceived > maxBytes && !exceeded) {
            exceeded = true;
            if (!res.headersSent) {
                res.writeHead(413, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ error: `Payload exceeds ${maxBytes} byte limit` }));
            }
            req.destroy();
        }
    });
    return () => exceeded;
}
