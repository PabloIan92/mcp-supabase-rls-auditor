# Supabase RLS & RPC Security Auditor MCP

Supabase RLS & RPC Security Auditor MCP is an Apify Standby MCP server that statically audits Supabase SQL migrations and frontend `.rpc()` calls offline. Catch missing Row Level Security (RLS), permissive `USING (true)` policies, unguarded `SECURITY DEFINER` RPCs, orphaned frontend `.rpc()` calls, and leaked service-role secrets before shipping to production. This **Apify Standby MCP server** lets **Supabase developers, indie SaaS founders, and security engineers** statically audit SQL migrations and TypeScript/JS client code in under 60 seconds.

[Run on Apify Store](https://apify.com/pabloian92/mcp-supabase-rls-auditor?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro) | [Try Free In-Browser Scanner](https://pabloian92.github.io/supabase-rls-auditor/?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro) | [Pro Ruleset (`$49`)](https://pablian.gumroad.com/l/scdaox?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro) | [Glama MCP Listing](https://glama.ai/mcp/servers/PabloIan92/mcp-supabase-rls-auditor)

[![Apify Actor](https://img.shields.io/badge/Apify-Standby%20MCP%20Actor-08AEE9?logo=apify)](https://apify.com/pabloian92/mcp-supabase-rls-auditor?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro)
[![Glama MCP Server](https://glama.ai/mcp/servers/PabloIan92/mcp-supabase-rls-auditor/badges/score.svg)](https://glama.ai/mcp/servers/PabloIan92/mcp-supabase-rls-auditor)

## Quickstart (Connect or Run Locally in <60 Seconds)

Add this Standby MCP server to Claude Desktop, Cursor, Windsurf, or any MCP client:

```json
{
  "mcpServers": {
    "supabase-rls-auditor": {
      "url": "https://pabloian92--mcp-supabase-rls-auditor.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_API_TOKEN"
      }
    }
  }
}
```

Or run locally against your own repository (Python 3.11+, zero external database connection):

```bash
git clone https://github.com/PabloIan92/mcp-supabase-rls-auditor.git
cd mcp-supabase-rls-auditor
pip install -e .
ACTOR_TEST_PAY_PER_EVENT=true python -m src.main
```

Trigger an audit via `curl`:

```bash
curl -X POST "http://localhost:3000/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"supabase_rls_audit","arguments":{"project_path":"/app/project","format":"json","fail_on":"critical"}}}'
```

## 5 Deterministic Security Rules Checked

Tool: `supabase_rls_audit` (inputs: `project_path`, optional `format` [`json`|`markdown`], optional `fail_on` severity threshold). Backed by **19 test cases** (`tests/test_auditor.py` and `tests/test_mcp_server.py`) and standard-library Python scanning.

| Rule ID | Severity | What It Detects |
| :--- | :---: | :--- |
| `RLS-001` | CRITICAL | Public table defined in `CREATE TABLE` without `ENABLE ROW LEVEL SECURITY` |
| `RLS-002` | HIGH | Policy granting unrestricted access (such as `USING (true)` or `WITH CHECK (true)`) |
| `RPC-001` | HIGH | `SECURITY DEFINER` function missing `SET search_path` or `auth.uid()` authorization guard |
| `RPC-002` | HIGH | Frontend `.rpc()` call referencing a missing or dropped SQL function |
| `SEC-001` | CRITICAL | Potential secret (`SUPABASE_SERVICE_ROLE_KEY`, `VITE_*_SECRET`, JWTs) exposed in client files |

Scans all `.sql` migration files, root `.env.example`, and `.ts`, `.tsx`, `.js`, `.jsx` files under `src/`.

## Sample JSON Output

```json
{
  "status": "failed",
  "summary": {
    "total_findings": 4,
    "critical": 2,
    "high": 2,
    "medium": 0,
    "low": 0
  },
  "findings": [
    {
      "rule_id": "RLS-001",
      "severity": "CRITICAL",
      "file": "supabase/migrations/001_init.sql",
      "message": "Table 'public.profiles' does not enable Row Level Security.",
      "fix": "Add: ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;"
    },
    {
      "rule_id": "RPC-001",
      "severity": "HIGH",
      "file": "supabase/migrations/001_init.sql",
      "message": "SECURITY DEFINER function 'public.get_user_profile' lacks SET search_path or auth.uid() check.",
      "fix": "Add SET search_path = public, pg_temp and enforce auth.uid() inside the function body."
    },
    {
      "rule_id": "SEC-001",
      "severity": "CRITICAL",
      "file": "src/api.ts",
      "message": "Potential service role credential referenced in client code.",
      "fix": "Remove service-role keys from client bundles and move privileged operations to server-side Edge Functions."
    }
  ]
}
```

## Transparent Pay-Per-Event Pricing & ROI

| Event | Price (USD) | When Charged |
| :--- | :---: | :--- |
| `supabase-rls-audit` | **$0.05** | Once per successfully returned Supabase security audit |
| `apify-actor-start` | **$0.00005** | One-time Standby container initialization |

- **Manual vs. Automated ROI:** Manually auditing SQL migrations and React/Next.js `.rpc()` call sites before every release takes 45-90 minutes and still misses subtle `SECURITY DEFINER` search-path gaps. Automated MCP audits run in under 1 second for **$0.05**.
- **Apify Free Tier:** Apify's free tier ($5/month platform credit) covers up to **99 full project audits per month**.
- **Zero-charge guarantee on invalid inputs:** Invalid paths or failed charges are never billed.

## Security, Zero-Credentials, Privacy & License

- **Zero-credentials & read-only:** Requires no Supabase URL, database password, or service-role key. Never connects to your live database or modifies project files.
- **Stateless & local-first:** Runs purely as static analysis inside the container (or locally on your machine with zero network access). No data stored externally.
- **Open-source MIT license:** Inspect every rule in `auditor/rules.py` before running in CI or agent workflows.

## FAQ & Limitations

### Does this auditor need my Supabase database password or live connection?
No. It performs 100% static analysis on local SQL migrations and `src/` client files. It never opens a database connection or runs live queries.

### Why did `RPC-002` flag an RPC function that exists in my Supabase Dashboard?
Because the scan is static, `RPC-002` checks frontend `.rpc()` calls against functions defined in your scanned `.sql` migrations. Functions created manually in the Supabase Dashboard without a matching migration file will appear as missing until dumped into migrations.

## Connected Security & DevOps Stack

| Resource | Best For | Pricing |
| :--- | :--- | :--- |
| **[Supabase RLS Guard (Browser Scanner)](https://pabloian92.github.io/supabase-rls-auditor/?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro)** | Paste SQL migrations locally (`connect-src 'none'`, zero upload) | **Free (`$0`)** · MIT License |
| **[Supabase RLS Auditor Pro (Gumroad)](https://pablian.gumroad.com/l/scdaox?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro)** | Extended CI/CD audit pack, remediation templates & Gateway Pro API key | **`$49` one-time** |
| **[Webhook DLQ Shield (Gumroad)](https://pablian.gumroad.com/l/dtczmd?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro)** | Zero-loss FastAPI + SQLite WAL webhook intake & replay for SaaS backends | **`$99` Blueprint** / **`$499` 72h DFY** |
| **[n8n Reliability Auditor MCP (Apify)](https://apify.com/pabloian92/mcp-n8n-reliability-auditor?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro)** | Audit n8n webhook & DLQ workflows directly from Cursor or Claude | **`$0.05/audit`** Pay-Per-Event |
| **[24 Free Browser DevOps Micro-Tools](https://pabloian92.github.io/dev-automation-tools-hub/?utm_source=github&utm_medium=readme&utm_campaign=mcp-supabase-rls-cro)** | Zero-upload JSON, JWT, SQL, and webhook checks in one static hub | **Free (`$0`)** · MIT License |

### What SQL and frontend structures have known limitations?
The parser handles standard Supabase migration patterns without requiring a full PostgreSQL server, so deeply nested CTEs or unusual dollar-quoted blocks may be skipped. Client scanning targets `.ts`, `.tsx`, `.js`, and `.jsx` files under `src/`; monorepos should pass the specific app directory in `project_path`.
